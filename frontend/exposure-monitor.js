(() => {
    'use strict';
    const base = location.protocol === 'file:' ? 'http://127.0.0.1:9999' : location.origin;
    const root = () => document.getElementById('exposure-monitor-workspace');
    const escape = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    const recentProfiles = ['hak5-cloud-c2', 'gophish', 'evilginx', 'nessus', 'acunetix', 'openvas', 'nexpose', 'burp-enterprise', 'laplas-clipper', 'amadey', 'risepro', 'immortal-dropper', 'shadow-c2', 'geacon-pro', 'locust', 'pikvm', 'artex', 'cyberstrikeai', 'pentagi', 'strix', 'scopeweaver', 'agent-zero', 'redamon', 'cairn', 'xalgorix', 'decepticon', 'cyberstrike', 'redcell'];
    const SCANNER_CATS = new Set(['Security scanner', 'Remote access tool']);
    const savedView = () => { try { return localStorage.getItem('mantis_exposure_view') === 'table' ? 'table' : 'grid'; } catch (_) { return 'grid'; } };
    const state = {
        tools: [], filter: '', category: 'all', country: 'all', obsFilter: 'all', sort: 'name',
        viewMode: savedView(), openMenu: '',
        selected: '', drawerTab: 'overview', detail: null, busy: '', editing: null,
        shodanDepth: '1', limit: 100, hostQuery: '', hostState: 'all', hostProvider: 'all', hostPage: 1, hostPageSize: 25,
    };
    const modal = () => document.getElementById('exposure-modal-overlay');
    let modalTrigger = null, session = 0;
    const canEdit = () => { const user = window.MantisAuth?.getUser?.(); return !user || window.MantisAuth.isAdmin(); };

    async function request(path, options = {}) {
        const response = await fetch(base + path, {headers: {'Content-Type': 'application/json'}, ...options});
        const result = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(result.detail || result.error || `HTTP ${response.status}`);
        return result;
    }

    function date(value) {
        if (!value) return 'Not checked';
        const time = new Date(value);
        return Number.isFinite(time.getTime()) ? time.toLocaleDateString() : value;
    }

    function dateTime(value) {
        if (!value) return 'Not checked';
        const time = new Date(value);
        return Number.isFinite(time.getTime()) ? time.toLocaleString() : value;
    }

    function toolIcon(tool) {
        const cat = String(tool.category || '').toLowerCase();
        if (cat.includes('phish')) return 'security';
        if (cat.includes('ai') || cat.includes('agent')) return 'smart_toy';
        if (cat.includes('scanner')) return 'search';
        if (cat.includes('remote')) return 'dns';
        if (cat.includes('malware') || cat.includes('rat') || cat.includes('stealer') || cat.includes('dropper')) return 'bug_report';
        return 'terminal';
    }

    function provStatus(provider) {
        if (!window.MantisApiKeysUI?.keyState) return { tone: 'missing', text: `${provider}: not configured` };
        const ownOnly = provider !== 'validin' || window.MantisApiKeysUI.keyState(provider).source === 'server';
        const key = window.MantisApiKeysUI.keyState(provider, { browserOnly: ownOnly });
        const problem = key.usable && { rejected: 'key rejected', no_permission: 'limited by plan' }[key.note?.problem];
        const tone = problem ? 'problem' : ({ ready: 'ready', missing_config: 'problem', not_used_here: 'problem', unreadable_key: 'problem' }[key.status] || 'missing');
        return { tone, text: key.text || `${provider}: ${tone}` };
    }

    function providerDots(providers) {
        const list = providers || [];
        return `<div class="exposure-prov-dots">${list.slice(0, 4).map(p => {
            const st = provStatus(p);
            const abbr = p.slice(0, 3);
            return `<span class="exposure-prov-dot ${st.tone}" title="${escape(st.text)}">${escape(abbr)}</span>`;
        }).join('')}${list.length > 4 ? `<span class="exposure-prov-dot missing" title="${escape(list.slice(4).join(', '))}">+${list.length - 4}</span>` : ''}</div>`;
    }

    function intelSummaryBadge(tool) {
        const stored = tool.count;
        const pub = Number(tool.offensive_ai_intel?.unique_ip_count || 0);
        if (stored !== null && stored > 0) {
            return `<span class="exposure-intel-pill is-active" title="Locally stored passive search-index leads">${stored.toLocaleString()} lead${stored === 1 ? '' : 's'}${tool.new_count > 0 ? ` <span class="exposure-new-tag">+${tool.new_count}</span>` : ''}</span>`;
        }
        if (pub > 0) {
            return `<span class="exposure-intel-pill is-published" title="Published Offensive AI Intelligence records (contextual, not live exposure)">${pub.toLocaleString()} published</span>`;
        }
        if (stored === 0 && tool.observed_at) {
            return `<span class="exposure-intel-pill is-zero" title="Checked ${escape(dateTime(tool.observed_at))} with 0 matching leads">0 leads</span>`;
        }
        return `<span class="exposure-intel-pill is-unchecked" title="No local provider check saved yet">Not checked</span>`;
    }

    function filteredTools() {
        const q = state.filter.trim().toLowerCase();
        const list = state.tools.filter(tool => {
            if (state.category !== 'all' && tool.category !== state.category) return false;
            if (state.country !== 'all' && !(tool.countries || []).includes(state.country)) return false;
            if (state.obsFilter === 'with_leads' && !(tool.count > 0)) return false;
            if (state.obsFilter === 'zero' && !(tool.count === 0 && tool.observed_at)) return false;
            if (state.obsFilter === 'unchecked' && Boolean(tool.observed_at)) return false;
            if (state.obsFilter === 'published' && !(tool.offensive_ai_intel?.unique_ip_count > 0)) return false;
            if (q && !`${tool.name} ${tool.description} ${tool.category}`.toLowerCase().includes(q)) return false;
            return true;
        });
        return list.sort((a, b) => {
            if (state.sort === 'leads') return (b.count ?? -1) - (a.count ?? -1) || a.name.localeCompare(b.name);
            if (state.sort === 'latest') return String(b.observed_at || '').localeCompare(String(a.observed_at || '')) || a.name.localeCompare(b.name);
            if (state.sort === 'published') return Number(b.offensive_ai_intel?.unique_ip_count || 0) - Number(a.offensive_ai_intel?.unique_ip_count || 0) || a.name.localeCompare(b.name);
            return a.name.localeCompare(b.name);
        });
    }

    function card(tool) {
        const menuOpen = state.openMenu === tool.id;
        return `<article class="exposure-card" data-exposure-open="${escape(tool.id)}" role="button" tabindex="0" aria-label="Open ${escape(tool.name)} details">
            <div>
                <div class="exposure-card-head">
                    <span class="exposure-logo" aria-hidden="true"><span class="material-symbols-outlined">${toolIcon(tool)}</span></span>
                    <div class="exposure-title-block">
                        <div class="exposure-title-row"><h3>${escape(tool.name)}</h3></div>
                        <span class="exposure-cat-pill">${escape(tool.category)}</span>
                    </div>
                    <div class="exposure-menu-wrap">
                        <button type="button" class="exposure-menu-btn" data-exposure-menu="${escape(tool.id)}" title="More actions" aria-label="More actions for ${escape(tool.name)}" aria-expanded="${menuOpen}"><span class="material-symbols-outlined" aria-hidden="true">more_vert</span></button>
                        ${menuOpen ? `<div class="exposure-menu-pop" role="menu">
                            <button type="button" data-exposure-detail="${escape(tool.id)}"><span class="material-symbols-outlined" aria-hidden="true">visibility</span> Open details</button>
                            <button type="button" data-exposure-queries="${escape(tool.id)}"><span class="material-symbols-outlined" aria-hidden="true">code</span> View queries</button>
                            <button type="button" data-exposure-refresh="${escape(tool.id)}" ${state.busy ? 'disabled' : ''}><span class="material-symbols-outlined" aria-hidden="true">sync</span> Check providers</button>
                            ${!SCANNER_CATS.has(tool.category) ? `<button type="button" data-exposure-kb="${escape(tool.name)}"><span class="material-symbols-outlined" aria-hidden="true">bug_report</span> Malware &amp; Tools</button>` : ''}
                        </div>` : ''}
                    </div>
                </div>
                <p class="exposure-desc">${escape(tool.description)}</p>
            </div>
            <div class="exposure-card-foot">
                ${intelSummaryBadge(tool)}
                ${providerDots(tool.providers)}
            </div>
        </article>`;
    }

    function renderTable(listed) {
        return `<div class="exposure-table-wrap"><table class="exposure-table">
            <thead><tr>
                <th>Tool</th>
                <th>Category</th>
                <th>Stored Observations</th>
                <th>Published Records</th>
                <th>Last Checked</th>
                <th>Sources</th>
                <th>Actions</th>
            </tr></thead>
            <tbody>${listed.map(t => {
                const storedTxt = t.count === null ? 'Not checked' : `${t.count.toLocaleString()}${t.new_count > 0 ? ` (+${t.new_count})` : ''}`;
                const pubCount = Number(t.offensive_ai_intel?.unique_ip_count || 0);
                const pubTxt = pubCount > 0 ? pubCount.toLocaleString() : '—';
                return `<tr data-exposure-open="${escape(t.id)}">
                    <td><div class="exposure-table-tool"><span class="exposure-logo" aria-hidden="true"><span class="material-symbols-outlined">${toolIcon(t)}</span></span><div><strong>${escape(t.name)}</strong><div class="exposure-table-sub">${escape(t.description)}</div></div></div></td>
                    <td><span class="exposure-cat-pill">${escape(t.category)}</span></td>
                    <td class="mono">${escape(storedTxt)}</td>
                    <td class="mono">${escape(pubTxt)}</td>
                    <td class="hd-muted">${escape(date(t.observed_at))}</td>
                    <td>${providerDots(t.providers)}</td>
                    <td><div class="exposure-table-actions">
                        <button type="button" class="exposure-mini-btn" data-exposure-detail="${escape(t.id)}" title="Open details">Details</button>
                        <button type="button" class="exposure-mini-btn" data-exposure-refresh="${escape(t.id)}" ${state.busy ? 'disabled' : ''} title="Check providers"><span class="material-symbols-outlined" aria-hidden="true">sync</span></button>
                    </div></td>
                </tr>`;
            }).join('')}</tbody>
        </table></div>`;
    }

    function renderCatalog(listed) {
        if (!listed.length) return '<div class="exposure-empty">No tool profiles match the current filters.</div>';
        return state.viewMode === 'table'
            ? renderTable(listed)
            : `<div class="exposure-grid">${listed.map(card).join('')}</div>`;
    }

    function render() {
        const target = root();
        if (!target) return;
        const catCounts = new Map();
        for (const t of state.tools) catCounts.set(t.category, (catCounts.get(t.category) || 0) + 1);
        const categories = [...catCounts.keys()].sort((a, b) => a.localeCompare(b));
        const countries = [...new Set(state.tools.flatMap(t => t.countries || []))].sort();
        const listed = filteredTools();
        const missing = recentProfiles.filter(id => !state.tools.some(tool => tool.id === id));

        target.innerHTML = `<section class="exposure-view">
            <header class="page-header">
                <div class="page-header-main">
                    <div class="page-header-title-row"><span class="material-symbols-outlined page-header-icon" data-nav-icon-tab="exposure-monitor" aria-hidden="true">sensors</span><h1 class="page-header-title">C2 &amp; Tool Exposure</h1></div>
                    <p class="page-header-description">Browse curated C2 framework, malware, phishing, AI red-team, and exposed scanner profiles. Passive search-index leads do not confirm malicious infrastructure.</p>
                </div>
                <div class="page-header-actions"><span class="page-header-meta">${state.tools.length} profiles · On-demand checks</span></div>
            </header>
            ${missing.length ? `<div class="exposure-stale" role="status"><span class="material-symbols-outlined" aria-hidden="true">info</span><span>The running backend has an older Exposure catalog (${state.tools.length} loaded). Restart MANTIS to load the newest profiles.</span></div>` : ''}
            <nav class="exposure-cat-tabs" aria-label="Tool categories">
                <button type="button" class="exposure-cat-tab ${state.category === 'all' ? 'active' : ''}" data-exposure-cat="all">All <span class="exposure-cat-count">${state.tools.length}</span></button>
                ${categories.map(c => `<button type="button" class="exposure-cat-tab ${state.category === c ? 'active' : ''}" data-exposure-cat="${escape(c)}">${escape(c)} <span class="exposure-cat-count">${catCounts.get(c)}</span></button>`).join('')}
            </nav>
            <div class="exposure-toolbar">
                <label class="exposure-search-box"><span class="material-symbols-outlined" aria-hidden="true">search</span><input id="exposure-filter" type="search" placeholder="Search tools, descriptions, categories..." value="${escape(state.filter)}"></label>
                <select id="exposure-country" aria-label="Observed country"><option value="all">All countries</option>${countries.map(v => `<option value="${escape(v)}" ${state.country === v ? 'selected' : ''}>${escape(v)}</option>`).join('')}</select>
                <select id="exposure-obs-filter" aria-label="Observation status">
                    <option value="all" ${state.obsFilter === 'all' ? 'selected' : ''}>All statuses</option>
                    <option value="with_leads" ${state.obsFilter === 'with_leads' ? 'selected' : ''}>With stored leads</option>
                    <option value="published" ${state.obsFilter === 'published' ? 'selected' : ''}>With published intel</option>
                    <option value="zero" ${state.obsFilter === 'zero' ? 'selected' : ''}>Checked (0 leads)</option>
                    <option value="unchecked" ${state.obsFilter === 'unchecked' ? 'selected' : ''}>Not checked</option>
                </select>
                <select id="exposure-sort" aria-label="Sort profiles">
                    <option value="name" ${state.sort === 'name' ? 'selected' : ''}>Sort: Name</option>
                    <option value="leads" ${state.sort === 'leads' ? 'selected' : ''}>Sort: Stored leads</option>
                    <option value="published" ${state.sort === 'published' ? 'selected' : ''}>Sort: Published records</option>
                    <option value="latest" ${state.sort === 'latest' ? 'selected' : ''}>Sort: Latest checked</option>
                </select>
                <select id="exposure-depth" aria-label="Shodan scan depth" title="Pages to retrieve from Shodan (up to 100 results per page).">
                    <option value="1" ${state.shodanDepth === '1' ? 'selected' : ''}>Shodan: 1 page</option>
                    <option value="5" ${state.shodanDepth === '5' ? 'selected' : ''}>Shodan: 5 pages</option>
                    <option value="10" ${state.shodanDepth === '10' ? 'selected' : ''}>Shodan: 10 pages</option>
                    <option value="100" ${state.shodanDepth === '100' ? 'selected' : ''}>Shodan: All pages</option>
                </select>
                <div class="exposure-view-toggle" role="group" aria-label="Presentation mode">
                    <button type="button" class="exposure-view-btn ${state.viewMode === 'grid' ? 'active' : ''}" data-exposure-view="grid" aria-pressed="${state.viewMode === 'grid'}"><span class="material-symbols-outlined" aria-hidden="true" style="font-size:16px;">grid_view</span> Grid</button>
                    <button type="button" class="exposure-view-btn ${state.viewMode === 'table' ? 'active' : ''}" data-exposure-view="table" aria-pressed="${state.viewMode === 'table'}"><span class="material-symbols-outlined" aria-hidden="true" style="font-size:16px;">list</span> Table</button>
                </div>
                <span class="exposure-result-count">${listed.length} shown</span>
            </div>
            <div id="exposure-groups">${renderCatalog(listed)}</div>
            <div id="exposure-feedback" role="status" aria-live="polite"></div>
        </section>`;

        target.querySelector('#exposure-filter').addEventListener('input', event => {
            state.filter = event.target.value;
            const matches = filteredTools();
            target.querySelector('#exposure-groups').innerHTML = renderCatalog(matches);
            target.querySelector('.exposure-result-count').textContent = `${matches.length} shown`;
        });
        target.querySelector('#exposure-country').onchange = e => { state.country = e.target.value; render(); };
        target.querySelector('#exposure-obs-filter').onchange = e => { state.obsFilter = e.target.value; render(); };
        target.querySelector('#exposure-sort').onchange = e => { state.sort = e.target.value; render(); };
        target.querySelector('#exposure-depth').onchange = e => { state.shodanDepth = e.target.value; };
    }

    function ensureDrawerTabs() {
        const hdr = modal()?.querySelector('.galaxy-modal-header');
        if (!hdr) return;
        let tabs = modal().querySelector('#exposure-drawer-tabs');
        if (!tabs) {
            tabs = document.createElement('nav');
            tabs.id = 'exposure-drawer-tabs';
            tabs.className = 'exposure-drawer-tabs';
            tabs.setAttribute('aria-label', 'Tool detail sections');
            hdr.insertAdjacentElement('afterend', tabs);
        }
        const curCount = (state.detail?.hosts || []).length;
        const histCount = (state.detail?.historical_hosts || []).length;
        const tool = state.tools.find(t => t.id === state.selected);
        const qCount = Array.isArray(tool?.queries) ? tool.queries.length : Object.keys(tool?.queries || {}).length;
        const items = [
            ['overview', 'Overview'],
            ['observations', `Observations (${curCount})`],
            ['sources', 'Sources'],
            ['history', `History (${histCount})`],
            ['queries', `Queries (${qCount})`],
        ];
        tabs.innerHTML = items.map(([id, label]) =>
            `<button type="button" class="exposure-drawer-tab ${state.drawerTab === id ? 'active' : ''}" data-drawer-tab="${id}">${escape(label)}</button>`
        ).join('');
    }

    function renderHostCard(host) {
        const st = host.status || (host.in_latest_snapshot === false ? 'historical' : 'current');
        const evidence = Array.isArray(host.evidence) ? host.evidence : [];
        const stateLabel = ({ current: 'Current', stale: 'Stale', historical: 'Historical' }[st] || 'Current');
        return `<article class="exposure-host"${evidence.length && evidence.some(e => window.MantisUtils?.aiWithheld?.(e.provider)) ? ' data-ai-withheld' : ''}>
            <div class="exposure-host-main">
                <strong>${escape(host.value)}${host.port ? `:${host.port}` : ''}</strong>
                <span class="exposure-state-badge is-${escape(st)}">${stateLabel}</span>
                ${host.new ? '<span class="exposure-new">New</span>' : ''}
                <span class="exposure-confidence">${escape(host.confidence || 'single source')}</span>
            </div>
            <div class="exposure-host-meta">${[host.country, host.service, host.title, host.first_checked ? `First saved ${date(host.first_checked)}` : '', host.last_checked ? `Last checked ${date(host.last_checked)}` : ''].filter(Boolean).map(v => `<span>${escape(v)}</span>`).join('')}</div>
            <div class="exposure-host-sources">
                ${[...new Set(evidence.map(e => e.provider).filter(Boolean))].map(p => `<span>${escape(p)}</span>`).join('')}
                <button type="button" class="exposure-pivot-btn" data-exposure-prefill-ioc="${escape(host.value)}">Prefill IOC Search</button>
                <button type="button" class="exposure-pivot-btn" data-exposure-prefill-infra="${escape(host.value)}">Prefill Infra Search</button>
            </div>
            ${evidence.length ? `<details class="exposure-evidence-fold"><summary>Supporting queries (${evidence.length})</summary><ul class="exposure-evidence-list">${evidence.map(e => `<li><strong>${escape(e.provider || 'provider')}</strong>${e.observed_at ? ` · <span class="hd-muted">${escape(e.observed_at)}</span>` : ''}: <code>${escape(e.query || '')}</code></li>`).join('')}</ul></details>` : ''}
        </article>`;
    }

    function renderDetail() {
        const tool = state.tools.find(item => item.id === state.selected);
        const data = state.detail;
        if (!tool) return;
        ensureDrawerTabs();
        document.getElementById('exposure-modal-title').textContent = tool.name;
        document.getElementById('exposure-modal-subtitle').textContent = `${tool.category} · ${data?.observed_at ? `Last checked ${dateTime(data.observed_at)}` : 'No local check saved'}`;
        const body = document.getElementById('exposure-modal-body');
        const copyBtn = document.getElementById('exposure-copy-all');
        const allHosts = data ? [...(data.hosts || []), ...(data.historical_hosts || [])] : [];
        const queries = Array.isArray(tool.queries) ? tool.queries : Object.entries(tool.queries || {}).map(([provider, query]) => ({id: provider, provider, query}));

        if (state.drawerTab === 'queries') {
            copyBtn.disabled = !queries.length;
            copyBtn.setAttribute('aria-label', 'Copy all hunting queries');
            document.getElementById('exposure-modal-count').textContent = `${queries.length} curated provider quer${queries.length === 1 ? 'y' : 'ies'}`;
            const edit = queries.find(item => item.id === state.editing);
            body.innerHTML = `<p class="hd-muted" style="margin:0;">Exact passive search queries executed by Check providers. ${canEdit() ? 'Edits apply on the next check.' : 'Only an administrator can change them.'}</p>
                ${canEdit() ? '<div class="exposure-query-toolbar"><button type="button" data-exposure-add><span class="material-symbols-outlined" aria-hidden="true">add</span> Add query</button></div>' : ''}
                ${canEdit() && state.editing !== null ? `<form id="exposure-query-form" class="exposure-query-form">
                    <label>Provider<select name="provider" required>${['shodan','fofa','censys','zoomeye','validin'].map(p => `<option value="${p}" ${edit?.provider === p ? 'selected' : ''}>${p.toUpperCase()}</option>`).join('')}</select></label>
                    <label>Search query<textarea name="query" rows="3" maxlength="4000" required>${escape(edit?.query || '')}</textarea></label>
                    <div><button type="submit">Save query</button><button type="button" data-exposure-cancel>Cancel</button></div>
                </form>` : ''}
                <div class="exposure-query-list">${queries.map(item => `<article class="exposure-query-card"><div class="exposure-query-card-head"><span>${escape(item.provider)}</span>${canEdit() ? `<div><button type="button" data-exposure-edit="${escape(item.id)}" title="Edit query"><span class="material-symbols-outlined" aria-hidden="true">edit</span></button><button type="button" data-exposure-delete="${escape(item.id)}" title="Delete query"><span class="material-symbols-outlined" aria-hidden="true">delete</span></button></div>` : ''}</div><code>${escape(item.query)}</code></article>`).join('') || '<div class="exposure-empty">No queries for this profile.</div>'}</div>`;
            return;
        }

        copyBtn.disabled = !allHosts.length;
        copyBtn.setAttribute('aria-label', 'Copy all host leads');
        document.getElementById('exposure-modal-count').textContent = data ? `${(data.hosts || []).length} current · ${(data.historical_hosts || []).length} historical` : 'Loading…';

        if (!data) {
            body.innerHTML = '<div class="exposure-empty">Loading stored observations…</div>';
            return;
        }

        if (state.drawerTab === 'overview') {
            const shodan = data.provider_status?.shodan;
            const canFetchMore = shodan?.status === 'ok' && shodan.total > shodan.returned && localStorage.getItem('ioc_shodan_key')?.trim();
            body.innerHTML = `
                <p style="margin:0; font-size:0.84rem; line-height:1.55; color:#cbd5e1;">${escape(tool.description)}</p>
                <div class="exposure-overview-grid">
                    <div class="exposure-overview-stat"><span>Stored Leads (Current)</span><strong>${(data.hosts || []).length.toLocaleString()}</strong></div>
                    <div class="exposure-overview-stat"><span>Historical Leads</span><strong>${(data.historical_hosts || []).length.toLocaleString()}</strong></div>
                    <div class="exposure-overview-stat"><span>Published Records</span><strong>${tool.offensive_ai_intel ? Number(tool.offensive_ai_intel.unique_ip_count || 0).toLocaleString() : 'None'}</strong></div>
                    <div class="exposure-overview-stat"><span>Last Checked</span><strong style="font-size:0.86rem;">${escape(date(data.observed_at))}</strong></div>
                </div>
                <p class="hd-muted" style="margin:0; font-size:0.78rem;">${escape(data.note || 'No provider check saved yet.')} Passive search-index leads do not confirm active or malicious infrastructure; published records are contextual and distinct from live observations.</p>
                ${data.offensive_ai_intel ? `<div class="exposure-host"><strong style="font-size:0.8rem;">Published Offensive AI Intelligence</strong><div class="exposure-host-meta"><span>${Number(data.offensive_ai_intel.unique_ip_count || 0).toLocaleString()} unique IPs</span><span>Feed ${escape(data.offensive_ai_intel.feed_published_at || 'cached')}</span></div></div>` : ''}
                <div class="exposure-summary-actions">
                    <button type="button" class="sigma-btn-primary hd-small" data-exposure-refresh="${escape(tool.id)}" ${state.busy ? 'disabled' : ''}><span class="material-symbols-outlined" aria-hidden="true">sync</span> Check providers</button>
                    ${!SCANNER_CATS.has(tool.category) ? `<button type="button" class="sigma-btn-secondary hd-small" data-exposure-kb="${escape(tool.name)}"><span class="material-symbols-outlined" aria-hidden="true">bug_report</span> Research in Malware &amp; Tools</button>` : ''}
                    ${allHosts.length && window.CaseTools ? `<button type="button" class="sigma-btn-secondary hd-small" data-exposure-case><span class="material-symbols-outlined" aria-hidden="true">add</span> Add observations to Case</button>` : ''}
                    ${canFetchMore ? `<button type="button" class="exposure-more-button" data-exposure-more="${escape(tool.id)}">Fetch 10 Shodan Pages</button><button type="button" class="exposure-more-button is-warn" data-exposure-all="${escape(tool.id)}">Fetch all pages (limit ${state.limit})</button>` : ''}
                </div>`;
            return;
        }

        if (state.drawerTab === 'sources') {
            const pStatuses = Object.entries(data.provider_status || {});
            body.innerHTML = `
                <p class="hd-muted" style="margin:0; font-size:0.78rem;">Supported passive search providers and local API key readiness. Checking providers uses your configured browser/account keys and never runs automatically.</p>
                <div class="exposure-hosts">
                    ${(tool.providers || []).map(p => {
                        const keySt = provStatus(p);
                        const runInfo = (data.provider_status || {})[p];
                        return `<div class="exposure-host">
                            <div class="exposure-host-main"><strong>${escape(p.toUpperCase())}</strong><span class="exposure-prov-dot ${keySt.tone}">${escape(keySt.tone)}</span>${runInfo ? `<span class="exposure-provider-state ${['ok','error'].includes(runInfo.status) ? runInfo.status : ''}">${escape(runInfo.status)}${runInfo.returned != null ? ` (${runInfo.returned}${runInfo.total > runInfo.returned ? ` of ${runInfo.total}` : ''})` : ''}</span>` : ''}</div>
                            <div class="exposure-host-meta"><span>${escape(keySt.text)}</span>${runInfo?.message ? `<span>${escape(runInfo.message)}</span>` : ''}</div>
                        </div>`;
                    }).join('')}
                </div>
                ${!pStatuses.length ? '<p class="hd-muted" style="font-size:0.76rem;">No provider check has been recorded for this tool yet.</p>' : ''}`;
            return;
        }

        if (state.drawerTab === 'history') {
            const hist = data.historical_hosts || [];
            body.innerHTML = hist.length
                ? `<p class="hd-muted" style="margin:0; font-size:0.78rem;">Hosts observed in earlier snapshots that were not returned in the latest check.</p><div class="exposure-hosts">${hist.map(renderHostCard).join('')}</div>`
                : '<div class="exposure-empty">No historical observations recorded yet. Run subsequent provider checks over time to track changes.</div>';
            return;
        }

        // Observations tab (current + stale stored leads with filter & pagination)
        const currentHosts = data.hosts || [];
        const hostProviders = [...new Set(currentHosts.flatMap(h => (h.evidence || []).map(e => e.provider).filter(Boolean)))].sort();
        const qLower = state.hostQuery.trim().toLowerCase();
        const filteredHosts = currentHosts.filter(host => {
            const provs = (host.evidence || []).map(e => e.provider).filter(Boolean);
            if (state.hostProvider !== 'all' && !provs.includes(state.hostProvider)) return false;
            if (qLower) {
                const hay = [host.value, host.port, host.country, host.service, host.title, ...provs].join(' ').toLowerCase();
                if (!hay.includes(qLower)) return false;
            }
            return true;
        });
        const totalPages = Math.max(1, Math.ceil(filteredHosts.length / state.hostPageSize));
        state.hostPage = Math.min(state.hostPage, totalPages);
        const pageHosts = filteredHosts.slice((state.hostPage - 1) * state.hostPageSize, state.hostPage * state.hostPageSize);
        body.innerHTML = `
            ${currentHosts.length ? `<div class="exposure-host-filters">
                <input type="search" id="exposure-host-search" placeholder="Filter IP, port, country or service..." value="${escape(state.hostQuery)}">
                <select id="exposure-host-provider" aria-label="Filter provider"><option value="all">All providers</option>${hostProviders.map(p => `<option value="${escape(p)}" ${state.hostProvider === p ? 'selected' : ''}>${escape(p)}</option>`).join('')}</select>
                <span class="hd-muted">${filteredHosts.length} shown</span>
            </div>` : ''}
            <div class="exposure-hosts">${pageHosts.map(renderHostCard).join('') || '<div class="exposure-empty">No stored observations for this profile yet. Use Check providers in Overview to query configured sources.</div>'}</div>
            ${totalPages > 1 ? `<div class="exposure-host-pager"><button type="button" class="sigma-btn-secondary hd-small" data-exposure-host-page="${state.hostPage - 1}" ${state.hostPage <= 1 ? 'disabled' : ''}>Previous</button><span class="hd-muted">Page ${state.hostPage} of ${totalPages}</span><button type="button" class="sigma-btn-secondary hd-small" data-exposure-host-page="${state.hostPage + 1}" ${state.hostPage >= totalPages ? 'disabled' : ''}>Next</button></div>` : ''}`;
        body.querySelector('#exposure-host-search')?.addEventListener('input', e => {
            state.hostQuery = e.target.value; state.hostPage = 1;
            const pos = e.target.selectionStart;
            renderDetail();
            const again = document.getElementById('exposure-host-search');
            if (again) { again.focus(); again.setSelectionRange(pos, pos); }
        });
        body.querySelector('#exposure-host-provider')?.addEventListener('change', e => { state.hostProvider = e.target.value; state.hostPage = 1; renderDetail(); });
    }

    function closeModal(restoreFocus = true) {
        if (modal()?.style.display !== 'flex') return;
        modal().style.display = 'none';
        state.selected = '';
        state.detail = null;
        document.getElementById('exposure-modal-feedback').textContent = '';
        if (restoreFocus && modalTrigger?.isConnected) modalTrigger.focus();
        modalTrigger = null;
    }

    function openModal() {
        if (!modal()) return;
        modal().style.display = 'flex';
        document.getElementById('exposure-modal-feedback').textContent = '';
        renderDetail();
        document.getElementById('exposure-modal-body').scrollTop = 0;
        document.getElementById('exposure-modal-close').focus();
    }

    async function copyAll() {
        if (state.drawerTab === 'queries') {
            const source = state.tools.find(item => item.id === state.selected)?.queries || [];
            const queries = Array.isArray(source) ? source : Object.entries(source).map(([provider, query]) => ({provider, query}));
            if (queries.length) await copyText(queries.map(item => `${item.provider}: ${item.query}`).join('\n'), `Copied ${queries.length} hunting quer${queries.length === 1 ? 'y' : 'ies'}`);
            return;
        }
        const hosts = state.detail?.hosts || [];
        if (!hosts.length) return;
        const values = hosts.map(host => host.port ? `${host.value.includes(':') ? `[${host.value}]` : host.value}:${host.port}` : host.value).join('\n');
        await copyText(values, `Copied ${hosts.length} host lead${hosts.length === 1 ? '' : 's'}`);
    }

    async function copyText(values, message) {
        const feedback = document.getElementById('exposure-modal-feedback');
        try {
            if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(values);
            feedback.textContent = message;
        } catch (_) { feedback.textContent = 'Copy failed. Check clipboard permission.'; }
    }

    async function open() {
        if (!root()) return;
        const mine = session;
        closeModal(false);
        state.selected = '';
        state.detail = null;
        state.openMenu = '';
        root().innerHTML = '<div class="exposure-empty exposure-loading">Loading exposure catalog…</div>';
        try {
            const answer = await request('/api/exposure-monitor'), tools = answer.tools || [];
            if (mine !== session) return;
            state.tools = tools;
            state.limit = answer.request_limit || 100;
            if (root()?.querySelector('.exposure-loading')) render();
        } catch (error) {
            if (mine === session && root()?.querySelector('.exposure-loading')) root().innerHTML = `<div class="exposure-empty">Could not load Exposure Monitor: ${escape(error.message)}</div>`;
        }
    }

    async function show(toolId, trigger, initialTab = 'overview') {
        const mine = session;
        modalTrigger = trigger;
        state.openMenu = '';
        state.selected = toolId;
        state.drawerTab = initialTab;
        state.editing = null;
        state.detail = null;
        state.hostQuery = '';
        state.hostProvider = 'all';
        state.hostPage = 1;
        openModal();
        try {
            const detail = await request(`/api/exposure-monitor/${encodeURIComponent(toolId)}`);
            if (mine === session && state.selected === toolId && modal()?.style.display === 'flex') {
                state.detail = detail;
                renderDetail();
            }
        } catch (error) {
            if (mine === session && state.selected === toolId) document.getElementById('exposure-modal-body').innerHTML = `<div class="exposure-empty">Could not load evidence: ${escape(error.message)}</div>`;
        }
    }

    document.addEventListener('mantis:key-status', () => {
        const groups = root()?.querySelector('#exposure-groups');
        if (groups) groups.innerHTML = renderCatalog(filteredTools());
    });

    function requestCount(tool, pages) {
        const ready = provider => localStorage.getItem(`ioc_${provider}_key`)?.trim() || (provider === 'validin' && window.MantisApiKeysUI?.keyState?.(provider)?.usable);
        const queries = Object.values(tool?.queries || {}).filter(item => ready(item.provider));
        const shodan = queries.filter(item => item.provider === 'shodan').length;
        return { shodan, all: Math.min(state.limit, shodan * pages + queries.length - shodan) };
    }

    async function refresh(toolId, shodanPages = null) {
        if (state.busy) return;
        const mine = session;
        const pages = shodanPages ? parseInt(shodanPages, 10) : (parseInt(state.shodanDepth || '1', 10) || 1);
        const count = requestCount(state.tools.find(item => item.id === toolId), pages);
        if (pages > 1 && count.shodan) {
            state.busy = toolId;
            const agreed = await window.mantisConfirm({ title: 'Check Several Pages', confirmText: 'Check', message: `This check can send up to ${count.all} requests with your keys (${pages} pages per Shodan query). MANTIS stops at ${state.limit} requests.` });
            if (mine !== session) return;
            state.busy = '';
            if (!agreed) return;
        }
        state.busy = toolId;
        state.openMenu = '';
        render();
        const status = root()?.querySelector('#exposure-feedback');
        if (status) status.textContent = `Checking ${state.tools.find(item => item.id === toolId)?.name || toolId}…`;
        const keyNames = ['shodan', 'fofa', 'censys', 'zoomeye', 'validin'];
        const payload = {tool_id: toolId, shodan_pages: pages, ...Object.fromEntries(keyNames.map(name => [`${name}_key`, localStorage.getItem(`ioc_${name}_key`) || '']))};
        try {
            const data = await request('/api/exposure-monitor/refresh', {method: 'POST', body: JSON.stringify(payload)});
            if (mine !== session) return;
            const tools = (await request('/api/exposure-monitor')).tools || [];
            if (mine !== session) return;
            state.tools = tools;
            state.selected = toolId;
            state.drawerTab = 'observations';
            state.detail = data;
            state.busy = '';
            render();
            openModal();
        } catch (error) {
            if (mine !== session) return;
            state.busy = '';
            render();
            const fb = root()?.querySelector('#exposure-feedback');
            if (fb) fb.textContent = error.message;
        }
    }

    function prefillSearch(tab, value) {
        closeModal(false);
        document.querySelector(`.nav-item[data-tab="${tab}"]`)?.click();
        const input = document.getElementById('ioc-input');
        if (input) {
            input.value = value;
            input.dispatchEvent(new Event('input', { bubbles: true }));
            input.focus();
            window.showNotification?.('The indicator is entered. Choose your sources, then start the search.');
        }
    }

    function addObservationsToCase() {
        const tool = state.tools.find(item => item.id === state.selected);
        const data = state.detail;
        if (!tool || !data || !window.CaseTools) return;
        const allHosts = [...(data.hosts || []), ...(data.historical_hosts || [])].slice(0, 50);
        if (!allHosts.length) return;
        const items = allHosts.map(host => {
            const evidence = Array.isArray(host.evidence) ? host.evidence : [];
            const providers = [...new Set(evidence.map(e => e.provider).filter(Boolean))];
            const restricted = providers.find(p => !window.MantisUtils.mayExport(p));
            const st = host.status || (host.in_latest_snapshot === false ? 'historical' : 'current');
            return window.CaseTools.evidenceItem({
                kind: 'observation',
                title: `${host.value}${host.port ? `:${host.port}` : ''} (${tool.name} · ${st})`,
                source: restricted || 'C2 & Tool Exposure',
                record_id: `exposure:${tool.id}:${host.value}:${host.port || 0}:${st}`,
                collected_at: host.last_checked || data.observed_at || '',
                snapshot: {
                    tool_id: tool.id, tool_name: tool.name, category: tool.category,
                    value: host.value, port: host.port || null, status: st,
                    sources: providers, evidence, verification: 'passive search-index lead — unverified',
                },
            });
        });
        closeModal(false);
        window.CaseTools.addToCase({ title: `Add ${tool.name} observations to case`, open: 'evidence', notice: 'Passive search-index leads only.', items });
    }

    document.addEventListener('click', event => {
        if (event.target.closest('#exposure-modal-close')) return closeModal();
        if (event.target.closest('#exposure-copy-all')) return copyAll();
        const dtab = event.target.closest('[data-drawer-tab]');
        if (dtab) { state.drawerTab = dtab.dataset.drawerTab; renderDetail(); return; }
        const kb = event.target.closest('[data-exposure-kb]');
        if (kb) { closeModal(false); state.openMenu = ''; window.KnowledgeBase?.pivot('malware-tools', kb.dataset.exposureKb); return; }
        if (event.target.closest('[data-exposure-case]')) return addObservationsToCase();
        const preIoc = event.target.closest('[data-exposure-prefill-ioc]');
        if (preIoc) return prefillSearch('ioc-search', preIoc.dataset.exposurePrefillIoc);
        const preInfra = event.target.closest('[data-exposure-prefill-infra]');
        if (preInfra) return prefillSearch('infra', preInfra.dataset.exposurePrefillInfra);
        const hostPage = event.target.closest('[data-exposure-host-page]');
        if (hostPage) { state.hostPage = Number(hostPage.dataset.exposureHostPage) || 1; renderDetail(); return; }
        const more = event.target.closest('[data-exposure-more]');
        if (more) return refresh(more.dataset.exposureMore, 10);
        const allPages = event.target.closest('[data-exposure-all]');
        if (allPages) return refresh(allPages.dataset.exposureAll, 100);
        const refBtn = event.target.closest('[data-exposure-refresh]');
        if (refBtn) return refresh(refBtn.dataset.exposureRefresh);
        if (modal()?.contains(event.target) && state.drawerTab === 'queries') {
            if (event.target.closest('[data-exposure-add]')) { state.editing = ''; renderDetail(); return; }
            if (event.target.closest('[data-exposure-cancel]')) { state.editing = null; renderDetail(); return; }
            const edit = event.target.closest('[data-exposure-edit]');
            if (edit) { state.editing = edit.dataset.exposureEdit; renderDetail(); return; }
            const remove = event.target.closest('[data-exposure-delete]');
            if (remove) return deleteQuery(state.selected, remove.dataset.exposureDelete);
        }
        if (event.target === modal()) return closeModal();

        const target = root();
        if (!target || !target.contains(event.target)) {
            if (state.openMenu) { state.openMenu = ''; render(); }
            return;
        }
        const catBtn = event.target.closest('[data-exposure-cat]');
        if (catBtn) { state.category = catBtn.dataset.exposureCat; state.openMenu = ''; render(); return; }
        const viewBtn = event.target.closest('[data-exposure-view]');
        if (viewBtn) {
            state.viewMode = viewBtn.dataset.exposureView;
            try { localStorage.setItem('mantis_exposure_view', state.viewMode); } catch (_) {}
            state.openMenu = '';
            render();
            return;
        }
        const menuBtn = event.target.closest('[data-exposure-menu]');
        if (menuBtn) {
            event.stopPropagation();
            state.openMenu = state.openMenu === menuBtn.dataset.exposureMenu ? '' : menuBtn.dataset.exposureMenu;
            render();
            return;
        }
        const qBtn = event.target.closest('[data-exposure-queries]');
        if (qBtn) return show(qBtn.dataset.exposureQueries, qBtn, 'queries');
        const detBtn = event.target.closest('[data-exposure-detail]');
        if (detBtn) return show(detBtn.dataset.exposureDetail, detBtn, 'overview');
        const openEl = event.target.closest('[data-exposure-open]');
        if (openEl && !event.target.closest('button')) return show(openEl.dataset.exposureOpen, openEl, 'overview');
    });

    document.addEventListener('keydown', event => {
        if ((event.key === 'Enter' || event.key === ' ') && event.target.matches?.('.exposure-card[data-exposure-open]')) {
            event.preventDefault();
            show(event.target.dataset.exposureOpen, event.target, 'overview');
        }
    });

    async function deleteQuery(toolId, queryId) {
        const mine = session;
        if (!await window.mantisConfirm({ title: 'Delete Query', message: 'Delete this query for everyone who uses this MANTIS?', confirmText: 'Delete', danger: true }) || mine !== session) return;
        try {
            await request(`/api/exposure-monitor/${encodeURIComponent(toolId)}/queries/${encodeURIComponent(queryId)}`, {method: 'DELETE'});
            await reloadQueries(mine);
        } catch (error) { if (mine === session) document.getElementById('exposure-modal-feedback').textContent = error.message; }
    }

    async function reloadQueries(mine) {
        const tools = (await request('/api/exposure-monitor')).tools || [];
        if (mine !== session) return;
        state.tools = tools;
        state.editing = null;
        render();
        renderDetail();
        document.getElementById('exposure-modal-feedback').textContent = 'Query changes saved';
    }

    document.addEventListener('submit', async event => {
        if (event.target.id !== 'exposure-query-form') return;
        event.preventDefault();
        const form = event.target, mine = session;
        const payload = {provider: form.elements.provider.value, query: form.elements.query.value.trim()};
        const path = `/api/exposure-monitor/${encodeURIComponent(state.selected)}/queries${state.editing ? '/' + encodeURIComponent(state.editing) : ''}`;
        try {
            await request(path, {method: state.editing ? 'PUT' : 'POST', body: JSON.stringify(payload)});
            await reloadQueries(mine);
        } catch (error) { if (mine === session) document.getElementById('exposure-modal-feedback').textContent = error.message; }
    });

    modal()?.addEventListener('keydown', event => {
        if (event.key === 'Escape') { event.stopPropagation(); closeModal(); }
    });

    const pane = document.getElementById('exposure-monitor-pane');
    document.addEventListener('mantis:user-changed', () => {
        session += 1;
        closeModal(false);
        Object.assign(state, { tools: [], filter: '', category: 'all', country: 'all', obsFilter: 'all', sort: 'name', openMenu: '', selected: '', drawerTab: 'overview', detail: null, busy: '', editing: null, shodanDepth: '1' });
        for (const part of ['exposure-modal-title', 'exposure-modal-subtitle', 'exposure-modal-count', 'exposure-modal-body']) document.getElementById(part)?.replaceChildren();
        root()?.replaceChildren();
        if (pane && pane.style.display !== 'none') open();
    });
    if (pane) new MutationObserver(() => {
        if (pane.style.display === 'none') closeModal(false);
    }).observe(pane, {attributes: true, attributeFilter: ['style']});

    window.openExposureMonitor = open;
})();

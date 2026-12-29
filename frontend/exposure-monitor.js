(() => {
    'use strict';
    const base = location.protocol === 'file:' ? 'http://127.0.0.1:9999' : location.origin;
    const root = () => document.getElementById('exposure-monitor-workspace');
    const escape = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    const recentProfiles = ['hak5-cloud-c2', 'gophish', 'evilginx', 'nessus', 'acunetix', 'openvas', 'nexpose', 'burp-enterprise', 'laplas-clipper', 'amadey', 'risepro', 'immortal-dropper', 'shadow-c2', 'geacon-pro', 'locust', 'pikvm', 'artex', 'cyberstrikeai', 'pentagi', 'strix', 'scopeweaver', 'agent-zero', 'redamon', 'cairn', 'xalgorix', 'decepticon', 'cyberstrike', 'redcell'];
    const CASE_LIMIT = 50; // hosts offered at once in Add to Case
    const SCANNER_CATS = new Set(['Security scanner', 'Remote access tool']);
    const savedView = () => { try { return localStorage.getItem('mantis_exposure_view') === 'table' ? 'table' : 'grid'; } catch (_) { return 'grid'; } };
    const state = {
        tools: [], filter: '', category: 'all', country: 'all', obsFilter: 'all', sort: 'name',
        viewMode: savedView(), openMenu: '',
        selected: '', drawerTab: 'overview', detail: null, detailError: '', busy: '', check: null, editing: null,
        shodanDepth: '1', limit: 100, hostQuery: '', hostState: 'all', hostProvider: 'all', hostPage: 1, hostPageSize: 25,
    };
    const modal = () => document.getElementById('exposure-modal-overlay');
    let modalTrigger = null, session = 0;
    const canEdit = () => { const user = window.MantisAuth?.getUser?.(); return !user || window.MantisAuth.isAdmin(); };

    async function request(path, options = {}) {
        let response;
        try { response = await fetch(base + path, {headers: {'Content-Type': 'application/json'}, ...options}); }
        catch (_) { throw new Error('MANTIS could not be reached. Check that it is running, then try again.'); }
        const result = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error([result.detail, result.error].find(text => text && typeof text === 'string') || `MANTIS answered with HTTP ${response.status}.`);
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
        const key = window.MantisApiKeysUI.keyState(provider, { server: false }); // a check never uses the key of the server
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
                            <button type="button" data-exposure-refresh="${escape(tool.id)}" ${checkState(tool)}><span class="material-symbols-outlined" aria-hidden="true">sync</span> ${CHECK}</button>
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
                        <button type="button" class="exposure-mini-btn" data-exposure-refresh="${escape(t.id)}" ${checkState(t)} aria-label="${CHECK}: ${escape(t.name)}"><span class="material-symbols-outlined" aria-hidden="true">sync</span></button>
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
            <nav class="mantis-tabs exposure-cat-tabs" aria-label="Tool categories">
                <button type="button" class="exposure-cat-tab ${state.category === 'all' ? 'active' : ''}" data-exposure-cat="all">All <span class="exposure-cat-count">${state.tools.length}</span></button>
                ${categories.map(c => `<button type="button" class="exposure-cat-tab ${state.category === c ? 'active' : ''}" data-exposure-cat="${escape(c)}">${escape(c)} <span class="exposure-cat-count">${catCounts.get(c)}</span></button>`).join('')}
            </nav>
            <div class="exposure-toolbar">
                <label class="exposure-search-box"><span class="material-symbols-outlined" aria-hidden="true">search</span><input id="exposure-filter" type="search" placeholder="Search tools, descriptions, categories..." value="${escape(state.filter)}"></label>
                <select id="exposure-country" class="country-select" aria-label="Observed country">${window.MantisUtils.COUNTRY_SELECT}<option value="all">All countries</option>${countries.map(v => `<option value="${escape(v)}" ${state.country === v ? 'selected' : ''}>${window.MantisUtils.countryOption(v)}</option>`).join('')}</select>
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
                <div class="mantis-tabs exposure-view-toggle" role="group" aria-label="Presentation mode">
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

    // ---- Passive check: what it sends, whether it can start, and how it goes ----
    const NAMES = { shodan: 'Shodan', fofa: 'FOFA', censys: 'Censys', zoomeye: 'ZoomEye', validin: 'Validin' };
    const CHECK = 'Run Passive Check';
    const nameOf = provider => NAMES[provider] || provider;
    const listOf = names => names.length < 2 ? names.join('') : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
    const count = (n, one, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
    const icon = name => `<span class="material-symbols-outlined" aria-hidden="true">${name}</span>`;
    const queriesOf = tool => Array.isArray(tool?.queries) ? tool.queries : Object.entries(tool?.queries || {}).map(([provider, query]) => ({id: provider, provider, query}));
    /** The server uses the keys that this browser sends, then the keys saved in the account. */
    const hasKey = provider => Boolean(localStorage.getItem(`ioc_${provider}_key`)?.trim() || window.MantisApiKeysUI?.keyState?.(provider, { server: false })?.usable);

    function checkPlan(tool) {
        const queries = queriesOf(tool), ready = queries.filter(item => hasKey(item.provider));
        const providers = list => [...new Set(list.map(item => item.provider))].map(nameOf);
        const missing = providers(queries.filter(item => !hasKey(item.provider)));
        const other = state.busy && state.busy !== tool.id ? state.tools.find(item => item.id === state.busy)?.name || 'another tool' : '';
        const reason = state.busy === tool.id ? 'This check is running.'
            : other ? `The check of ${other} is still running. You can start this one afterwards.`
            : !queries.length ? 'This profile has no search queries.'
            : !ready.length ? `A check needs your own API key for ${missing.length > 1 ? 'at least one of ' : ''}${listOf(missing)}.` : '';
        return { queries, ready, sources: providers(ready), missing, reason, needsKey: queries.length > 0 && !ready.length };
    }
    function checkState(tool) {
        const { reason } = checkPlan(tool);
        return `title="${escape(reason || 'Asks the search providers now, with your API keys')}"${reason ? ' disabled' : ''}`;
    }
    const checkButton = tool => `<button type="button" class="sigma-btn-primary hd-small" data-exposure-refresh="${escape(tool.id)}" ${checkState(tool)}>${icon('sync')} ${state.busy === tool.id ? 'Checking' : CHECK}</button>`;
    const keysButton = `<button type="button" class="sigma-btn-secondary hd-small" data-exposure-keys>${icon('key')} Open API Keys</button>`;
    function planText(tool) {
        const plan = checkPlan(tool), pages = parseInt(state.shodanDepth, 10) || 1;
        if (plan.reason) return plan.reason;
        return `Sends ${count(plan.ready.length, 'saved query', 'saved queries')} to ${listOf(plan.sources)} with your API keys.${pages > 1 && plan.sources.includes('Shodan') ? ` Shodan: up to ${pages} pages for each query.` : ''}${plan.missing.length ? ` Without a key and left out: ${listOf(plan.missing)}.` : ''}`;
    }

    const drawerShows = toolId => modal()?.style.display === 'flex' && state.selected === toolId;
    let ticker = 0;
    /** The line below the tabs. It stays visible in every tab while a check runs and after it ended. */
    function renderCheck() {
        const box = document.getElementById('exposure-check'), check = state.check;
        if (!box) return;
        box.hidden = !check || check.toolId !== state.selected;
        if (box.hidden) { box.innerHTML = ''; return; }
        if (check.status === 'running') {
            // The server answers once, when every query has ended. So there is a time, but no percentage.
            window.MantisUtils.showProgress(box, { label: `Checking ${listOf(check.sources)}`, detail: `${count(check.queries, 'query', 'queries')} sent. The result appears when all have ended. You can close this panel.`, meta: `${Math.round((Date.now() - check.started) / 1000)} s` });
            return;
        }
        const failed = check.status === 'failed';
        box.innerHTML = `<div class="hd-alert ${failed ? 'error' : check.problems ? 'warn' : 'ok'}" role="${failed ? 'alert' : 'status'}">${icon(failed ? 'error' : check.problems ? 'warning' : 'check_circle')}<span>${escape(check.text)}</span></div>`;
    }
    function endCheck(check, status, text, problems = false) {
        clearInterval(ticker);
        state.busy = '';
        state.check = { ...check, status, text, problems };
    }

    // ---- Drawer ----
    function renderTabs() {
        const tabs = document.getElementById('exposure-drawer-tabs'), tool = state.tools.find(t => t.id === state.selected), data = state.detail;
        const number = list => data ? ` (${(list || []).length})` : '';
        tabs.innerHTML = [
            ['overview', 'Overview'],
            ['observations', `Observations${number(data?.hosts)}`],
            ['sources', 'Sources'],
            ['history', `History${number(data?.historical_hosts)}`],
            ['queries', `Queries (${queriesOf(tool).length})`],
        ].map(([id, label]) => `<button type="button" role="tab" class="exposure-drawer-tab ${state.drawerTab === id ? 'active' : ''}" data-drawer-tab="${id}" aria-selected="${state.drawerTab === id}" tabindex="${state.drawerTab === id ? 0 : -1}">${escape(label)}</button>`).join('');
    }

    const providersOf = host => [...new Set((host.evidence || []).map(e => e.provider).filter(Boolean))];
    function filteredHosts() {
        const words = state.hostQuery.trim().toLowerCase();
        return (state.detail?.hosts || []).filter(host => (state.hostProvider === 'all' || providersOf(host).includes(state.hostProvider))
            && (!words || [host.value, host.port, host.country, host.service, host.title, ...providersOf(host)].join(' ').toLowerCase().includes(words)));
    }
    const address = host => host.port ? `${host.value.includes(':') ? `[${host.value}]` : host.value}:${host.port}` : host.value;

    /** What the copy button of this tab copies, or null when the tab has no list. */
    function copySet() {
        if (state.drawerTab === 'queries') {
            const queries = queriesOf(state.tools.find(item => item.id === state.selected));
            return { items: queries.map(item => `${item.provider}: ${item.query}`), noun: ['Query', 'Queries'], title: 'Copies provider and search query, one per line' };
        }
        if (state.drawerTab === 'observations') {
            const hosts = filteredHosts(), some = hosts.length < (state.detail?.hosts || []).length;
            return { items: hosts.map(address), noun: some ? ['Filtered Host', 'Filtered Hosts'] : ['Current Host', 'Current Hosts'], title: `Copies address and port of ${some ? 'the hosts that match the filter' : 'all current hosts'}, also from other pages, one per line` };
        }
        if (state.drawerTab === 'history') return { items: (state.detail?.historical_hosts || []).map(address), noun: ['Historical Host', 'Historical Hosts'], title: 'Copies address and port of all historical hosts, also from other pages, one per line' };
        return null;
    }
    function renderCopy() {
        const button = document.getElementById('exposure-copy-all'), set = copySet();
        button.hidden = !set?.items.length;
        if (button.hidden) return;
        button.title = set.title;
        button.innerHTML = `${icon('content_copy')} Copy ${count(set.items.length, ...set.noun)}`;
    }
    async function copyAll() {
        const set = copySet();
        if (!set?.items.length) return;
        const done = await window.MantisUtils.copyText(set.items.join('\n'));
        feedback(done ? `Copied ${count(set.items.length, ...set.noun.map(word => word.toLowerCase()))}` : 'Nothing was copied. The browser did not give access to the clipboard.', !done);
    }
    function feedback(text, failed = false) {
        const line = document.getElementById('exposure-modal-feedback');
        line.textContent = text;
        line.className = `exposure-feedback${failed ? ' is-error' : ''}`;
    }

    function renderHostCard(host) {
        const evidence = Array.isArray(host.evidence) ? host.evidence : [], providers = providersOf(host), past = host.status === 'historical';
        const facts = [host.service, host.title, host.first_checked ? `First saved ${date(host.first_checked)}` : '', past && host.last_checked ? `Last found ${date(host.last_checked)}` : ''].filter(Boolean).map(escape);
        if (host.country) facts.unshift(window.MantisUtils.country(host.country));
        return `<article class="exposure-host"${evidence.some(e => window.MantisUtils?.aiWithheld?.(e.provider)) ? ' data-ai-withheld' : ''}>
            <div class="exposure-host-main"><strong>${escape(address(host))}</strong>${host.new ? '<span class="sigma-badge valid" title="Not in the check before this one">New</span>' : ''}
                <span class="exposure-host-actions"><button type="button" class="sigma-btn-secondary hd-small" data-exposure-prefill-ioc="${escape(host.value)}" title="Opens IOC Search with this address. Nothing is sent before you start the search." aria-label="Open ${escape(host.value)} in IOC Search">IOC Search</button><button type="button" class="sigma-btn-secondary hd-small" data-exposure-prefill-infra="${escape(host.value)}" title="Opens Infra Search with this address. Nothing is sent before you start the search." aria-label="Open ${escape(host.value)} in Infra Search">Infra Search</button></span></div>
            ${facts.length ? `<div class="exposure-host-meta">${facts.map(v => `<span>${v}</span>`).join('')}</div>` : ''}
            ${evidence.length ? `<details class="exposure-evidence-fold"><summary>Found by ${escape(listOf(providers.map(nameOf)))}</summary><ul class="exposure-evidence-list">${evidence.map(e => `<li><strong>${escape(nameOf(e.provider || 'provider'))}</strong>${e.observed_at ? ` · <span class="hd-muted">${escape(e.observed_at)}</span>` : ''}: <code>${escape(e.query || '')}</code></li>`).join('')}</ul></details>` : ''}
        </article>`;
    }
    function hostList(hosts) {
        const pages = Math.max(1, Math.ceil(hosts.length / state.hostPageSize));
        state.hostPage = Math.min(state.hostPage, pages);
        const shown = hosts.slice((state.hostPage - 1) * state.hostPageSize, state.hostPage * state.hostPageSize);
        const step = (to, label) => `<button type="button" class="sigma-btn-secondary hd-small" data-exposure-host-page="${to}" ${to < 1 || to > pages ? 'disabled' : ''}>${label}</button>`;
        return `<div class="exposure-hosts">${shown.map(renderHostCard).join('')}</div>${pages > 1 ? `<div class="exposure-host-pager">${step(state.hostPage - 1, 'Previous')}<span class="hd-muted">Page ${state.hostPage} of ${pages}</span>${step(state.hostPage + 1, 'Next')}</div>` : ''}`;
    }

    const note = text => `<p class="hd-muted exposure-note">${escape(text)}</p>`;
    const uncheckedHtml = (tool, title) => { const plan = checkPlan(tool); return window.MantisUtils.stateHtml('empty', title, planText(tool), `${checkButton(tool)}${plan.needsKey ? ` ${keysButton}` : ''}`); };

    function overviewHtml(tool, data) {
        const current = data.hosts || [], past = data.historical_hosts || [], published = data.offensive_ai_intel || tool.offensive_ai_intel;
        const facts = [];
        if (data.observed_at) facts.push(['Current hosts', current.length, data.new_count > 0 ? `${data.new_count.toLocaleString()} new since the check before` : 'Found by the last check']);
        if (past.length) facts.push(['Historical hosts', past.length, 'Found only by earlier checks']);
        if (published?.unique_ip_count > 0) facts.push(['Published addresses', Number(published.unique_ip_count), `Offensive AI Intelligence${published.feed_published_at ? `, ${date(published.feed_published_at)}` : ''}`]);
        const plan = checkPlan(tool), shodan = data.provider_status?.shodan, more = shodan?.status === 'ok' && shodan.total > shodan.returned && hasKey('shodan');
        const off = state.busy ? `disabled title="${escape(plan.reason)}"` : '';
        return `<p class="exposure-lead">${escape(tool.description)}</p>
            ${facts.length ? `<dl class="exposure-facts">${facts.map(([label, value, detail]) => `<div><dt>${label}</dt><dd>${value.toLocaleString()}</dd><dd class="hd-muted">${escape(detail)}</dd></div>`).join('')}</dl>` : ''}
            ${data.stale ? note('The last check is more than 7 days old. Hosts can have changed since then.') : ''}
            ${data.not_saved?.length || data.not_shared ? note(data.note) : ''}
            <div class="exposure-actions">${checkButton(tool)}
                ${plan.needsKey ? keysButton : ''}
                ${more ? `<button type="button" class="sigma-btn-secondary hd-small" data-exposure-more="${escape(tool.id)}" ${off || 'title="Runs the check again with up to 10 pages for each Shodan query. MANTIS asks first."'}>Check 10 Shodan Pages</button><button type="button" class="sigma-btn-secondary hd-small" data-exposure-all="${escape(tool.id)}" ${off || `title="Runs the check again with all Shodan pages, at most ${state.limit} requests. MANTIS asks first."`}>Check All Shodan Pages</button>` : ''}
                ${current.length + past.length && window.CaseTools ? `<button type="button" class="sigma-btn-secondary hd-small" data-exposure-case title="You choose the hosts in the next step">${icon('add')} Add ${current.length + past.length > CASE_LIMIT ? `First ${CASE_LIMIT} Hosts` : 'Hosts'} to Case</button>` : ''}
                ${!SCANNER_CATS.has(tool.category) ? `<button type="button" class="sigma-btn-secondary hd-small" data-exposure-kb="${escape(tool.name)}">${icon('bug_report')} Open in Malware &amp; Tools</button>` : ''}</div>
            ${note(`${planText(tool)} Results are leads from search indexes. They do not show that a host is active or malicious.`)}`;
    }

    function sourcesHtml(tool, data) {
        const rows = (tool.providers || []).map(provider => {
            const key = provStatus(provider), run = (data.provider_status || {})[provider];
            const label = { ready: 'Ready', problem: 'Needs attention' }[key.tone] || 'No key';
            const result = !run ? 'Not checked yet' : run.status === 'not configured' ? 'Left out, no key' : run.status === 'error' ? 'Failed'
                : `${count(Number(run.returned) || 0, 'result')}${run.total > run.returned ? ` of ${Number(run.total).toLocaleString()}` : ''}`;
            return `<tr><td><strong>${escape(nameOf(provider))}</strong></td><td><span class="sigma-badge ${{ ready: 'valid', problem: 'medium' }[key.tone] || 'neutral'}" title="${escape(key.text)}">${label}</span>${key.tone === 'problem' ? `<small class="hd-muted">${escape(key.text)}</small>` : ''}</td>
                <td><span${run?.status === 'error' ? ' class="exposure-failed"' : ''}>${escape(result)}</span>${run?.message ? `<small class="hd-muted">${escape(run.message)}</small>` : ''}</td></tr>`;
        });
        if (!rows.length) return window.MantisUtils.stateHtml('empty', 'No sources', 'This profile has no search queries.');
        return `<div class="hd-table-wrap" tabindex="0" role="region" aria-label="Sources"><table class="hd-table exposure-sources"><thead><tr><th>Source</th><th>API key</th><th>Last check</th></tr></thead><tbody>${rows.join('')}</tbody></table></div>
            ${data.observed_at ? note(`${data.requests ? `${count(data.requests.sent, 'request')} sent, limit ${data.requests.limit}. ` : ''}${data.note || ''}`) : ''}
            ${checkPlan(tool).missing.length ? `<div class="exposure-actions">${keysButton}</div>` : ''}`;
    }

    function observationsHtml(tool, data) {
        const hosts = data.hosts || [];
        if (!data.observed_at) return uncheckedHtml(tool, 'Not checked yet');
        if (!hosts.length) return data.not_shared ? window.MantisUtils.stateHtml('empty', 'No hosts to show', data.note) : uncheckedHtml(tool, 'The last check found no hosts');
        const providers = [...new Set(hosts.flatMap(providersOf))].sort(), found = filteredHosts();
        return `<div class="exposure-host-filters">
                <input type="search" class="hd-input" id="exposure-host-search" placeholder="Filter address, port, country or service" aria-label="Filter hosts" value="${escape(state.hostQuery)}">
                ${providers.length > 1 ? `<select class="hd-input" id="exposure-host-provider" aria-label="Filter by source"><option value="all">All sources</option>${providers.map(p => `<option value="${escape(p)}" ${state.hostProvider === p ? 'selected' : ''}>${escape(nameOf(p))}</option>`).join('')}</select>` : ''}
                ${found.length < hosts.length ? `<span class="hd-muted">${found.length} of ${hosts.length}</span>` : ''}
            </div>
            ${found.length ? hostList(found) : window.MantisUtils.stateHtml('search', 'No host matches', 'Change or clear the filter.')}`;
    }

    function historyHtml(data) {
        const hosts = data.historical_hosts || [];
        return hosts.length ? note('Hosts from earlier checks that the last check did not find.') + hostList(hosts)
            : window.MantisUtils.stateHtml('empty', 'No historical hosts', data.observed_at ? 'A host appears here when a later check does not find it again.' : 'This list needs at least two checks.');
    }

    function queriesHtml(tool) {
        const queries = queriesOf(tool), edit = queries.find(item => item.id === state.editing), may = canEdit();
        const act = (name, item, glyph, label) => `<button type="button" class="sgm-icon-btn" data-exposure-${name}="${escape(item.id)}" title="${label}" aria-label="${label}: ${escape(nameOf(item.provider))}">${icon(glyph)}</button>`;
        return `<div class="exposure-query-head">${note(`${CHECK} sends these queries. ${may ? 'Changes apply to the next check.' : 'Only an administrator can change them.'}`)}${may ? `<button type="button" class="sigma-btn-secondary hd-small" data-exposure-add>${icon('add')} Add Query</button>` : ''}</div>
            ${may && state.editing !== null ? `<form id="exposure-query-form" class="exposure-query-form">
                <label>Provider<select class="hd-input" name="provider" required>${Object.entries(NAMES).map(([p, label]) => `<option value="${p}" ${edit?.provider === p ? 'selected' : ''}>${label}</option>`).join('')}</select></label>
                <label>Search query<textarea class="hd-input" name="query" rows="3" maxlength="4000" required>${escape(edit?.query || '')}</textarea></label>
                <div class="exposure-actions"><button type="submit" class="sigma-btn-primary hd-small">Save Query</button><button type="button" class="sigma-btn-secondary hd-small" data-exposure-cancel>Cancel</button></div>
            </form>` : ''}
            ${queries.length ? `<div class="exposure-query-list">${queries.map(item => `<article class="exposure-query"><strong>${escape(nameOf(item.provider))}</strong><code>${escape(item.query)}</code>${may ? `<span class="exposure-query-actions">${act('edit', item, 'edit', 'Edit query')}${act('delete', item, 'delete', 'Delete query')}</span>` : ''}</article>`).join('')}</div>` : window.MantisUtils.stateHtml('empty', 'No queries', 'A check needs at least one query.')}`;
    }

    function renderDetail() {
        const tool = state.tools.find(item => item.id === state.selected), data = state.detail;
        if (!tool) return;
        const focused = document.activeElement && modal().contains(document.activeElement);
        document.getElementById('exposure-modal-title').textContent = tool.name;
        const checked = data ? data.observed_at : tool.observed_at;
        document.getElementById('exposure-modal-subtitle').textContent = `${tool.category} · ${checked ? `Last check ${dateTime(checked)}` : 'Not checked yet'}`;
        renderTabs();
        renderCheck();
        renderCopy();
        const body = document.getElementById('exposure-modal-body');
        body.innerHTML = state.drawerTab === 'queries' ? queriesHtml(tool)
            : state.detailError ? window.MantisUtils.stateHtml('error', 'The saved results could not be loaded', state.detailError, `<button type="button" class="sigma-btn-secondary hd-small" data-exposure-reload>${icon('refresh')} Try Again</button>`)
            : !data ? window.MantisUtils.stateHtml('loading', 'Loading saved results')
            : { overview: overviewHtml, sources: sourcesHtml, observations: observationsHtml, history: (_, saved) => historyHtml(saved) }[state.drawerTab](tool, data);
        body.querySelector('#exposure-host-search')?.addEventListener('input', e => {
            state.hostQuery = e.target.value; state.hostPage = 1;
            const pos = e.target.selectionStart;
            renderDetail();
            const again = document.getElementById('exposure-host-search');
            if (again) { again.focus(); again.setSelectionRange(pos, pos); }
        });
        body.querySelector('#exposure-host-provider')?.addEventListener('change', e => { state.hostProvider = e.target.value; state.hostPage = 1; renderDetail(); });
        // The pressed button was replaced. Without focus in the drawer, Escape and Tab would act on the page behind it.
        if (focused && !modal().contains(document.activeElement)) document.querySelector('#exposure-drawer-tabs .active')?.focus();
    }

    function closeModal(restoreFocus = true) {
        if (modal()?.style.display !== 'flex') return;
        modal().style.display = 'none';
        state.selected = '';
        state.detail = null;
        state.detailError = '';
        feedback('');
        if (restoreFocus && modalTrigger?.isConnected) modalTrigger.focus();
        modalTrigger = null;
    }

    function openModal() {
        if (!modal()) return;
        modal().style.display = 'flex';
        feedback('');
        renderDetail();
        document.getElementById('exposure-modal-body').scrollTop = 0;
        document.getElementById('exposure-modal-close').focus();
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
        state.detailError = '';
        state.hostQuery = '';
        state.hostProvider = 'all';
        state.hostPage = 1;
        if (state.check?.status !== 'running') state.check = null;
        openModal();
        await loadDetail();
    }

    async function loadDetail() {
        const mine = session, toolId = state.selected;
        state.detailError = '';
        renderDetail();
        try {
            const detail = await request(`/api/exposure-monitor/${encodeURIComponent(toolId)}`);
            if (mine !== session || !drawerShows(toolId)) return;
            state.detail = detail;
        } catch (error) {
            if (mine !== session || !drawerShows(toolId)) return;
            state.detailError = error.message;
        }
        if (state.drawerTab !== 'queries') renderDetail(); else { renderTabs(); renderCopy(); } // keeps a form that is being filled in
    }

    document.addEventListener('mantis:key-status', () => {
        const groups = root()?.querySelector('#exposure-groups');
        if (groups) groups.innerHTML = renderCatalog(filteredTools());
        if (modal()?.style.display === 'flex' && ['overview', 'sources'].includes(state.drawerTab)) renderDetail();
    });

    function requestCount(tool, pages) {
        const queries = checkPlan(tool).ready;
        const shodan = queries.filter(item => item.provider === 'shodan').length;
        return { shodan, all: Math.min(state.limit, shodan * pages + queries.length - shodan) };
    }

    /** Asks the providers once. Progress and result are shown in the drawer when it is open for this tool, otherwise on the page. */
    async function refresh(toolId, shodanPages = null) {
        const tool = state.tools.find(item => item.id === toolId), mine = session;
        if (!tool) return;
        const plan = checkPlan(tool), fromDrawer = drawerShows(toolId);
        const pageLine = text => { const line = root()?.querySelector('#exposure-feedback'); if (line) line.textContent = text; };
        const redraw = () => { render(); if (modal()?.style.display === 'flex' && !(state.drawerTab === 'queries' && state.editing !== null)) renderDetail(); else if (drawerShows(toolId)) renderCheck(); };
        if (plan.reason) { if (fromDrawer) feedback(plan.reason, true); else pageLine(plan.reason); return; }
        const pages = shodanPages ? parseInt(shodanPages, 10) : (parseInt(state.shodanDepth || '1', 10) || 1);
        const cost = requestCount(tool, pages);
        if (pages > 1 && cost.shodan) {
            state.busy = toolId;
            const agreed = await window.mantisConfirm({ title: 'Check Several Pages', confirmText: 'Check', message: `This check can send up to ${cost.all} requests with your keys (${pages} pages per Shodan query). MANTIS stops at ${state.limit} requests.` });
            if (mine !== session) return;
            state.busy = '';
            if (!agreed) return;
        }
        const check = state.check = { toolId, status: 'running', started: Date.now(), sources: plan.sources, queries: plan.ready.length };
        state.busy = toolId;
        state.openMenu = '';
        feedback('');
        redraw();
        pageLine(`Checking ${tool.name}: ${count(plan.ready.length, 'query', 'queries')} to ${listOf(plan.sources)}.`);
        clearInterval(ticker);
        ticker = setInterval(renderCheck, 1000);
        const payload = {tool_id: toolId, shodan_pages: pages, ...Object.fromEntries(Object.keys(NAMES).map(name => [`${name}_key`, localStorage.getItem(`ioc_${name}_key`) || '']))};
        let data;
        try {
            data = await request('/api/exposure-monitor/refresh', {method: 'POST', body: JSON.stringify(payload)});
        } catch (error) {
            if (mine !== session) return;
            endCheck(check, 'failed', `${tool.name}: ${error.message.replace(/\b(shodan|fofa|censys|zoomeye|validin): /g, (_, name) => `${nameOf(name)}: `)}`);
            redraw();
            pageLine(state.check.text);
            if (!drawerShows(toolId)) window.showNotification?.(state.check.text, 'error');
            return;
        }
        // The answer of a check has no history. A failure here does not undo the check.
        const [answer, saved] = await Promise.all([request('/api/exposure-monitor').catch(() => null), request(`/api/exposure-monitor/${encodeURIComponent(toolId)}`).catch(() => null)]);
        if (mine !== session) return;
        if (answer) state.tools = answer.tools || [];
        const key = host => `${host.value}|${host.port || ''}`, found = new Set((data.hosts || []).map(key));
        const detail = saved && !data.not_saved ? saved : { ...saved, stale: false, ...data, historical_hosts: (saved?.historical_hosts || []).filter(host => !found.has(key(host))) };
        const problems = Object.entries(data.provider_status || {}).filter(([, run]) => run.status === 'error' || run.queries_failed);
        endCheck(check, 'done', `The check of ${tool.name} found ${count((data.hosts || []).length, 'host')}${data.new_count > 0 ? `, ${data.new_count.toLocaleString()} new` : ''}.${problems.map(([name, run]) => ` ${nameOf(name)} ${run.status === 'error' ? 'failed' : 'is incomplete'}${run.message ? `: ${run.message}` : ''}.`).join('').replace(/\.\.+/g, '.')}`, problems.length > 0);
        if (drawerShows(toolId)) {
            state.detail = detail;
            state.detailError = '';
            if (state.drawerTab === 'overview') state.drawerTab = 'observations';
            redraw();
        } else if (!fromDrawer && modal()?.style.display !== 'flex' && pane?.style.display !== 'none') {
            Object.assign(state, { selected: toolId, drawerTab: 'observations', detail, detailError: '', editing: null, hostQuery: '', hostProvider: 'all', hostPage: 1 });
            render();
            openModal();
        } else {
            redraw();
            window.showNotification?.(state.check.text, problems.length ? 'warning' : 'success');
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
        const allHosts = [...(data.hosts || []), ...(data.historical_hosts || [])].slice(0, CASE_LIMIT);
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
        if (dtab) { state.drawerTab = dtab.dataset.drawerTab; state.hostPage = 1; feedback(''); renderDetail(); return; }
        if (event.target.closest('[data-exposure-reload]')) return loadDetail();
        if (event.target.closest('[data-exposure-keys]')) { closeModal(false); window.openSettingsSection?.('api'); return; }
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
        } catch (error) { if (mine === session) feedback(error.message, true); }
    }

    async function reloadQueries(mine) {
        const tools = (await request('/api/exposure-monitor')).tools || [];
        if (mine !== session) return;
        state.tools = tools;
        state.editing = null;
        render();
        renderDetail();
        feedback('Query changes saved');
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
        } catch (error) { if (mine === session) feedback(error.message, true); }
    });

    modal()?.addEventListener('keydown', event => {
        if (event.key === 'Escape') { event.stopPropagation(); closeModal(); return; }
        const tabs = [...modal().querySelectorAll('[data-drawer-tab]')], at = tabs.indexOf(event.target);
        const to = at < 0 ? -1 : { ArrowRight: (at + 1) % tabs.length, ArrowLeft: (at + tabs.length - 1) % tabs.length, Home: 0, End: tabs.length - 1 }[event.key] ?? -1;
        if (to >= 0) { event.preventDefault(); tabs[to].click(); modal().querySelector('.exposure-drawer-tab.active')?.focus(); return; }
        if (event.key !== 'Tab') return;
        const items = [...modal().querySelectorAll('button, input, select, textarea, summary, [tabindex]')].filter(el => el.tabIndex >= 0 && !el.disabled && el.getClientRects().length);
        if (event.target === items[event.shiftKey ? 0 : items.length - 1]) { event.preventDefault(); items[event.shiftKey ? items.length - 1 : 0].focus(); }
    });

    const pane = document.getElementById('exposure-monitor-pane');
    document.addEventListener('mantis:user-changed', () => {
        session += 1;
        closeModal(false);
        clearInterval(ticker);
        Object.assign(state, { tools: [], filter: '', category: 'all', country: 'all', obsFilter: 'all', sort: 'name', openMenu: '', selected: '', drawerTab: 'overview', detail: null, busy: '', check: null, editing: null, shodanDepth: '1' });
        for (const part of ['exposure-modal-title', 'exposure-modal-subtitle', 'exposure-drawer-tabs', 'exposure-check', 'exposure-modal-body']) document.getElementById(part)?.replaceChildren();
        root()?.replaceChildren();
        if (pane && pane.style.display !== 'none') open();
    });
    if (pane) new MutationObserver(() => {
        if (pane.style.display === 'none') closeModal(false);
    }).observe(pane, {attributes: true, attributeFilter: ['style']});

    window.openExposureMonitor = open;
})();

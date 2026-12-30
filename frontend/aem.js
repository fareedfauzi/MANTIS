// Asset & Exposure Management: seven sections over one organization profile (backend/aem/).
(function () {
    const { escapeHtml: esc, icon, badge, formatDate, safeUrl, openModal, stateHtml, getJson, showProgress, countries } = window.MantisUtils;
    const $ = id => document.getElementById(id);
    const number = n => Number(n || 0).toLocaleString();
    const words = text => { const t = String(text || '').replace(/_/g, ' '); return t.charAt(0).toUpperCase() + t.slice(1); };
    const TABS = { dashboard: ['Dashboard', 'grid_view'], assets: ['Assets', 'dns'], scanner: ['Assessments', 'upload_file'], vulnerabilities: ['Vulnerabilities', 'bug_report'], leaks: ['Leaks & Exposed Data', 'key'], intel: ['Threat Intelligence', 'radar'], catalog: ['Catalog', 'menu_book'] };
    const SUBTABS = {
        assets: { inventory: 'Inventory', review: 'To Review', suggestions: 'Suggestions', technologies: 'Technologies' },
        vulnerabilities: { cves: 'CVE Applicability', findings: 'Findings & Remediation' },
        leaks: { records: 'Leak Records', providers: 'Provider Checks', findings: 'Exposed Data Findings' },
        intel: { tier1: 'Tier 1: Alerts', tier2: 'Tier 2: To Review', reviewed: 'Reviewed', groups: 'Groups Against the Country' },
        catalog: { reference: 'Reference', checks: 'Assessment Checks' },
        profile: { details: 'Profile', activity: 'Activity Log' },
    };
    // What a list shows before anybody filters it.
    const DEFAULTS = { 'vulnerabilities.findings': { group: 'vulnerability', status: 'open' }, 'leaks.findings': { status: 'open' }, 'leaks.records': { view: 'open' }, 'catalog.reference': { topic: 'exposures' }, 'assets.inventory': { sort: 'criticality' }, 'vulnerabilities.cves': { sort: 'priority' } };
    const PAGE = 50;
    const TYPES = { ip: 'IP address', cidr: 'Network', url: 'URL', webapp: 'Web application', app: 'Application', repo: 'Repository', cloud: 'Cloud resource', asn: 'AS number' };
    const typeName = t => TYPES[t] || words(t);
    const OWNERSHIP = { owned: ['valid', 'Owned'], subsidiary: ['valid', 'Subsidiary'], third_party: ['neutral', 'Third party'], unknown: ['medium', 'Owner not confirmed'] };
    const OWNERS = [['owned', 'Owned by the organization'], ['subsidiary', 'Owned by a subsidiary'], ['third_party', 'Belongs to a third party']];
    const COVERAGE = { recent: 'Assessed', old: 'Assessment is old', never: 'Not assessed', not_applicable: 'Not assessed by tools' };
    const STATE = {
        confirmed_affected: ['critical', 'Confirmed affected'], version_match: ['high', 'Version match'], potentially_affected: ['medium', 'Potentially affected'], configuration_unknown: ['medium', 'Configuration unknown'], version_unknown: ['medium', 'Version unknown'],
        product_match: ['neutral', 'Product match'], insufficient_evidence: ['neutral', 'Insufficient evidence'], not_applicable: ['valid', 'Not applicable'], remediated: ['valid', 'Remediated'], observed: ['neutral', 'Observed'], 'not evaluated': ['neutral', 'Not evaluated'],
    };
    const TIER = { immediate: ['critical', 'Immediate'], high: ['high', 'High'], normal: ['neutral', 'Normal'], low: ['neutral', 'Low'] };
    const STATUS = { new: 'medium', needs_validation: 'medium', confirmed: 'high', in_remediation: 'low', awaiting_verification: 'low', risk_accepted: 'neutral', resolved: 'valid', dismissed: 'neutral' };
    const LEVEL = { critical: 'critical', high: 'high', medium: 'medium', low: 'low', info: 'neutral' };
    const DATA_STATE = { current: ['valid', 'Current'], stale: ['medium', 'Outdated'], not_performed: ['neutral', 'Not performed'], no_data: ['neutral', 'No data'], not_loaded: ['neutral', 'Not loaded'], unavailable: ['critical', 'Unavailable'] };
    const CHANGE = { new: 'New in the last 14 days', reopened: 'Reopened', not_seen: 'Not seen again', resolved: 'Resolved', known: 'Previously known' };
    // The state of a provider for this account, and of the last request for one asset.
    const PROVIDER_STATE = { not_configured: ['neutral', 'Not configured'], unverified: ['neutral', 'Configured, not verified'], available: ['valid', 'Available'], invalid_credentials: ['critical', 'Invalid credentials'], permission_denied: ['critical', 'Permission denied'], subscription_required: ['medium', 'Subscription required'], rate_limited: ['medium', 'Rate limited'], unavailable: ['critical', 'Temporarily unavailable'] };
    const CHECK_STATE = { complete: ['valid', 'Complete'], partial: ['medium', 'Partial results'], failed: ['critical', 'Request failed'], not_asked: ['neutral', 'Not asked'], not_monitored: ['neutral', 'Not known to the provider'], not_found: ['medium', 'Not found'], ambiguous: ['medium', 'Not clear'], auth_error: ['critical', 'Invalid credentials'], permission_denied: ['critical', 'Permission denied'], capability_unavailable: ['medium', 'Subscription required'], rate_limited: ['medium', 'Rate limited'], unsupported: ['neutral', 'Unsupported operation'], unexpected: ['critical', 'Answer refused'], timeout: ['critical', 'Temporarily unavailable'], unavailable: ['critical', 'Temporarily unavailable'], not_configured: ['neutral', 'Not configured'], not_enabled: ['neutral', 'Turned off'] };
    const LEAK_SOURCES = ['stealer', 'breach', 'ransomware'];
    const fresh = () => ({ orgs: null, org: 0, tab: 'dashboard', sub: Object.fromEntries(Object.entries(SUBTABS).map(([t, s]) => [t, Object.keys(s)[0]])), filters: {}, page: 0, options: null, reference: null, tags: [], checked: [], busy: '' });
    let state = fresh(), turn = 0, person = 0, timer = 0, wanted = null;

    const pane = () => $('aem-pane');
    const say = (text, kind = 'success') => window.showNotification?.(text, kind);
    const api = (path, method = 'GET', body) => getJson(`/api/aem${path}`, body === undefined ? { method } : { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const own = (path, ...rest) => api(`/orgs/${state.org}${path}`, ...rest);
    const query = values => new URLSearchParams(Object.entries(values).filter(([, v]) => v !== '' && v !== undefined && v !== null && v !== false)).toString();
    const current = () => state.orgs?.find(o => o.id === state.org);
    const isAdmin = () => !window.MantisAuth?.getUser?.() || window.MantisAuth.isAdmin();

    // ---- Small pieces ----
    const muted = text => `<span class="hd-muted">${esc(text)}</span>`;
    const mono = text => `<span class="hd-mono">${esc(text)}</span>`;
    const button = (label, glyph, attrs, kind = 'secondary') => `<button type="button" class="sigma-btn-${kind} hd-small" ${attrs}>${glyph ? icon(glyph) : ''} ${esc(label)}</button>`;
    const tone = (map, key) => badge(...(map[key] || ['neutral', words(key)]));
    const day = value => value ? esc(formatDate(String(value).slice(0, 10))) : muted('Unknown');
    const span = (from, to) => String(from).slice(0, 10) === String(to).slice(0, 10) ? day(to) : `${day(from)} to ${day(to)}`;
    const link = (url, text) => safeUrl(url) ? `<a class="tgm-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(text)} ${icon('open_in_new')}</a>` : esc(text);
    const linkButton = (attrs, text) => `<button type="button" class="ti-linkbtn" ${attrs}>${esc(text)}</button>`;
    const table = (columns, rows, cls = '') => `<div class="hd-table-wrap"><table class="hd-table aem-table ${cls}"><thead><tr>${columns.map(c => `<th scope="col">${c.startsWith('<') ? c : c ? esc(c) : '<span class="aem-hidden">Actions</span>'}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
    const facts = rows => `<dl class="hd-meta-list">${rows.filter(r => r[1]).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`;
    const section = (title, body, note = '', action = '') => `<div class="aem-section"><h4 class="mantis-section">${esc(title)}</h4>${action}</div>${note ? `<p class="hd-muted aem-note">${esc(note)}</p>` : ''}${body}`;
    const list = (items, none) => items.length ? `<ul class="aem-list">${items.map(i => `<li>${esc(i)}</li>`).join('')}</ul>` : `<p class="hd-muted">${esc(none)}</p>`;
    const chips = items => items.length ? `<div class="mantis-chips">${items.map(i => `<span class="mantis-chip">${esc(i)}</span>`).join('')}</div>` : muted('None');
    const panel = (title, body, action = '') => `<section class="sigma-panel ti-panel"><div class="ti-panel-head"><h4>${esc(title)}</h4>${action}</div>${body}</section>`;
    const alertBox = (kind, glyph, html) => `<div class="hd-alert ${kind}">${icon(glyph)} <span>${html}</span></div>`;
    const row = (attrs, title, note, side) => `<button type="button" class="ti-row" ${attrs}><span class="ti-row-main"><strong>${esc(title)}</strong><small>${esc(note)}</small></span><span class="ti-row-side">${side}</span></button>`;
    const select = (name, options, value, label, all = '') => `<select class="sigma-filter-select" name="${name}" aria-label="${esc(label)}">${all ? `<option value="">${esc(all)}</option>` : ''}${options.map(o => { const [v, t] = Array.isArray(o) ? o : [o, words(o) || 'Unknown']; return `<option value="${esc(v)}" ${v === (value ?? '') ? 'selected' : ''}>${esc(t)}</option>`; }).join('')}</select>`;
    const field = (label, control, hint = '', wide = false) => `<label class="aem-field ${wide ? 'wide' : ''}"><span>${esc(label)}</span>${control}${hint ? `<small>${esc(hint)}</small>` : ''}</label>`;
    const input = (name, value = '', attrs = '') => `<input class="hd-input" name="${name}" value="${esc(value)}" autocomplete="off" ${attrs}>`;
    const area = (name, value = '', attrs = 'rows="3"') => `<textarea class="hd-input" name="${name}" ${attrs}>${esc(value)}</textarea>`;
    const problemBox = '<p class="hd-alert error aem-problem" role="alert" hidden></p>';
    const product = t => [t.vendor === t.product ? '' : t.vendor, t.product].filter(Boolean).join(' ');
    const technology = t => `<span class="aem-tech">${esc(product(t))} ${t.version ? mono(t.version) : muted('version unknown')}${t.conflict ? badge('medium', 'Differs', 'Sources report different versions') : ''}</span>`;
    const percent = p => `${(p * 100).toFixed(p < 0.1 ? 1 : 0)}%`;
    const threat = intel => [intel?.kev && badge('critical', 'KEV', 'Listed in CISA KEV as exploited'), intel?.epss ? `<span title="Probability of exploitation in the next 30 days">EPSS ${percent(intel.epss)}</span>` : '', intel?.cvss ? `<span title="Severity score of the vulnerability">CVSS ${esc(intel.cvss)}</span>` : ''].filter(Boolean).join(' ') || muted('No data');
    const lines = text => text.split('\n').map(s => s.trim()).filter(Boolean);

    function values(form) {
        const out = Object.fromEntries([...new FormData(form)].filter(([, v]) => typeof v === 'string'));
        form.querySelectorAll('input[type="checkbox"]').forEach(box => { out[box.name] = box.checked; });
        return out;
    }

    /** A dialog with one form. `send` gets the values; a problem stays in the dialog, and the button waits for the answer. */
    function formModal({ title, fields, save, send, wide = false }) {
        const box = openModal({ title, body: `<form id="aem-form" class="aem-form">${fields}</form>${problemBox}`, footer: `<button type="button" class="sigma-btn-secondary" data-modal-close>Cancel</button><button type="submit" form="aem-form" class="sigma-btn-primary">${esc(save)}</button>` });
        box.dataset.aiWithheld = '';
        if (wide) box.classList.add('mantis-modal-wide');
        const form = box.querySelector('form'), submit = box.querySelector('[type="submit"]'), problem = box.querySelector('.aem-problem'), who = person;
        form.addEventListener('submit', async event => {
            event.preventDefault();
            submit.disabled = true;
            problem.hidden = true;
            try {
                await send(values(form), form);
                if (who === person) box.mantisClose(true);
            } catch (error) {
                problem.textContent = error.message;
                problem.hidden = false;
                submit.disabled = false;
            }
        });
        (form.querySelector('input:not([type="checkbox"]), select, textarea'))?.focus();
        return box;
    }

    // ---- Page ----
    function frame() {
        const org = current(), outside = state.tab === 'profile';
        pane().innerHTML = `${window.MantisPageHeader.render({ tab: 'aem', title: 'Exposure Management', actionsHtml: `${state.orgs?.length ? `<select id="aem-org" class="sigma-filter-select" aria-label="Organization profile">${state.orgs.map(o => `<option value="${o.id}" ${o.id === state.org ? 'selected' : ''}>${esc(o.name)}${o.is_shared ? ' (shared)' : ''}</option>`).join('')}</select>` : ''}
                ${org ? `<button type="button" class="sigma-btn-secondary hd-small ${outside ? 'active' : ''}" aria-pressed="${outside}" data-aem="profile">${icon('apartment')} Profile</button><button type="button" class="sigma-btn-primary hd-small" data-aem="refresh" title="Compares the inventory with the intelligence on this computer. No provider is asked.">${icon('sync')} Refresh Analysis</button>` : ''}` })}
            ${org ? `<div class="sigma-header-nav ti-nav"><div class="mantis-tabs sigma-nav-tabs" role="tablist" aria-label="Sections of Exposure Management">${Object.entries(TABS).map(([id, [label, glyph]]) => `<button type="button" role="tab" class="sigma-nav-tab ${id === state.tab ? 'active' : ''}" aria-selected="${id === state.tab}" data-aem-tab="${id}">${icon(glyph)} <span>${esc(label)}</span></button>`).join('')}</div></div>` : ''}
            <div class="sigma-content-area"><div id="aem-progress" class="hd-page-progress" ${state.busy ? '' : 'hidden'}></div><div id="aem-sub"></div><div id="aem-content" aria-live="polite"></div></div>`;
        if (state.busy) showProgress($('aem-progress'), { label: state.busy });
        window.dispatchEvent(new Event('mantis:subtab'));
    }

    async function open() {
        const mine = ++turn;
        if (!state.orgs) {
            frame();
            $('aem-content').innerHTML = stateHtml('loading', 'Loading profiles');
        }
        try {
            const [orgs, options] = await Promise.all([api('/orgs'), state.options || api('/options')]);
            if (mine !== turn) return;
            state.orgs = orgs.items;
            state.options = options;
            const target = wanted;
            wanted = null;
            if (target?.org && target.org !== state.org) Object.assign(state, { org: target.org, page: 0, tags: [] });
            if (!current()) {
                if (target?.org) say('This profile was deleted, or you cannot open it.', 'warning');
                Object.assign(state, { org: state.orgs[0]?.id || 0, filters: {}, page: 0 });
                return show();
            }
            if (!target) return show();
            go(target.tab || state.tab, target.sub, target.filters);
            target.then?.();
        } catch (error) {
            if (mine === turn) { frame(); $('aem-content').innerHTML = stateHtml('error', 'The profiles could not be loaded', error.message, button('Try again', 'refresh', 'data-aem="reload"')); }
        }
    }

    const viewKey = () => SUBTABS[state.tab] ? `${state.tab}.${state.sub[state.tab]}` : state.tab;
    const defaults = () => ({ ...DEFAULTS[viewKey()] });
    /** Opens a view with exactly these filters, for example from a number on the dashboard. */
    function go(tab, sub = '', filters = null) {
        state.tab = tab;
        if (sub) state.sub[tab] = sub;
        state.filters = { ...defaults(), ...filters };
        state.page = 0;
        show();
    }

    function show() {
        frame();
        if (!current()) {
            $('aem-content').innerHTML = stateHtml('empty', 'No organization profile yet', 'A profile holds the assets, findings and relevant threats of one organization or lab. Only you and administrators can see it until you share it.', `<button type="button" class="sigma-btn-primary" data-aem="new-org">${icon('add')} New Profile</button>`);
            return;
        }
        if (!Object.keys(state.filters).length) state.filters = defaults();
        const subs = SUBTABS[state.tab], on = state.sub[state.tab];
        $('aem-sub').innerHTML = `${subs ? `<div class="mantis-tabs sigma-nav-tabs aem-subtabs" role="tablist" aria-label="Views of ${esc(TABS[state.tab]?.[0] || 'Profile')}">${Object.entries(subs).map(([id, label]) => `<button type="button" role="tab" class="sigma-nav-tab ${id === on ? 'active' : ''}" aria-selected="${id === on}" data-aem-sub="${id}">${esc(label)} <small data-aem-count="${id}"></small></button>`).join('')}</div>` : ''}<div id="aem-toolbar">${toolbar()}</div>`;
        $('aem-content').innerHTML = '';
        load();
        if (subs) tabCounts();
    }

    const search = label => `<input type="search" class="hd-input" name="q" placeholder="${esc(label)}" aria-label="${esc(label)}" value="${esc(state.filters.q || '')}">`;
    const primary = (label, glyph, action) => `<button type="button" class="sigma-btn-primary hd-small" data-aem="${action}">${icon(glyph)} ${esc(label)}</button>`;
    const check = (name, label, title = '') => `<label class="hd-check" ${title ? `title="${esc(title)}"` : ''}><input type="checkbox" name="${name}" ${state.filters[name] ? 'checked' : ''}> ${esc(label)}</label>`;
    const tagFilter = () => state.tags.length ? select('tag', state.tags.map(t => [t, t]), state.filters.tag, 'Tag', 'All tags') : '';
    const checkedFilter = () => select('asset_id', state.checked.map(a => [String(a.id), a.value]), state.filters.asset_id, 'Asset', 'All assets');
    function toolbar() {
        const o = state.options, f = state.filters, key = viewKey();
        const line = (filters, actions = '') => `<form class="tgm-toolbar aem-filters">${filters}${actions ? `<span class="aem-actions">${actions}</span>` : ''}</form>`;
        const severity = select('severity', [['severe', 'Critical and high'], ...o.severities.map(s => [s, words(s)])], f.severity, 'Severity', 'All severities');
        const change = select('change', Object.entries(CHANGE), f.change, 'Change', 'All changes');
        const status = select('status', [['open', 'Open'], ['overdue', 'Overdue'], ...Object.keys(o.states).map(s => [s, words(s)]), ['all', 'Open and closed']], f.status, 'Status');
        const tier = select('tier', Object.entries(TIER).map(([k, v]) => [k, v[1]]), f.tier, 'Priority', 'All priorities');
        const sources = names => select('source', names.map(s => [s, o.sources[s]]), f.source, 'Source', 'All sources');
        switch (key) {
            case 'assets.inventory': return line(`${search('Search asset, owner or software')}${select('type', o.asset_types.map(t => [t, typeName(t)]), f.type, 'Type', 'All types')}${select('ownership', o.ownership.map(w => [w, OWNERSHIP[w][1]]), f.ownership, 'Ownership', 'All owners')}${select('exposure', o.exposures, f.exposure, 'Exposure', 'All exposures')}${select('criticality', o.levels, f.criticality, 'Criticality', 'All criticalities')}${select('attention', [['not_assessed', 'Not assessed recently'], ['stale', 'Not seen for 30 days'], ['conflicts', 'Different versions'], ['out_of_scope', 'Outside the profile']], f.attention, 'Needs attention', 'Any condition')}<span id="aem-tags">${tagFilter()}</span>${select('sort', [['criticality', 'Sort by criticality'], ['findings', 'Sort by findings'], ['last_seen', 'Sort by last seen'], ['first_seen', 'Sort by first seen'], ['value', 'Sort by name']], f.sort, 'Order')}`,
                `${button('Export CSV', 'download', 'data-aem="export-assets"')}${primary('Add Asset', 'add', 'new-asset')}`);
            case 'assets.review': return line(search('Search asset or software'));
            case 'assets.technologies': return line(search('Search product, vendor or version'), primary('Add Technology', 'add', 'new-tech'));
            case 'scanner': return line(`${search('Search name, file or tool')}${select('format', Object.entries({ ...o.formats, ...o.api_formats }), f.format, 'Format', 'All formats')}${select('status', [['complete', 'Imported'], ['failed', 'Failed']], f.status, 'Status', 'All results')}`, `${button('Fetch from Intruder', 'cloud_download', 'data-aem-check="intruder"')}${primary('Import Results', 'upload_file', 'import')}`);
            case 'vulnerabilities.cves': return line(`${search('Search CVE, asset or product')}${select('state', [['affected', 'All affected'], ['review', 'All to review'], ['closed', 'All closed'], ...Object.keys(o.vex).map(s => [s, STATE[s][1]])], f.state, 'State', 'All states')}${check('kev', 'Exploited only (KEV)')}${select('sort', [['priority', 'Sort by priority'], ['cvss', 'Sort by CVSS'], ['epss', 'Sort by EPSS'], ['last_seen', 'Sort by last seen']], f.sort, 'Order')}`, button('Export VEX', 'download', 'data-aem="export-vex"'));
            case 'vulnerabilities.findings': return line(`${search('Search finding, asset or owner')}${select('group', [['vulnerability', 'Vulnerabilities and weaknesses'], ['', 'All findings']], f.group, 'Kind')}${status}${change}${severity}${tier}${check('assigned', 'Planned work only', 'Findings with an owner, a due date, a running fix or an accepted risk')}`, primary('Add Finding', 'add', 'new-finding'));
            case 'leaks.findings': return line(`${search('Search finding, asset or owner')}${select('category', o.exposed_data.map(c => [c, o.categories[c]]), f.category, 'Category', 'All categories')}${status}${change}${severity}`, primary('Add Finding', 'add', 'new-finding'));
            case 'leaks.records': return line(`${search('Search record or reason')}${sources(LEAK_SOURCES)}${select('view', [['open', 'To review'], ['tier1', 'Direct matches to review'], ['confirmed', 'Confirmed'], ['reviewed', 'All reviewed']], f.view, 'Review state')}`);
            case 'leaks.providers': return line(`${select('provider', Object.entries(o.exposure_providers).filter(([k]) => k !== 'intruder'), f.provider, 'Provider', 'All providers')}<span id="aem-checked">${checkedFilter()}</span>${select('type', Object.entries(o.exposure_types), f.type, 'Observation type', 'All types')}${select('status', [['new', 'To review'], ['confirmed', 'Confirmed'], ['dismissed', 'Dismissed']], f.status, 'Review state', 'All review states')}<label class="aem-date">From <input type="date" class="hd-input" name="since" value="${esc(f.since || '')}"></label><label class="aem-date">To <input type="date" class="hd-input" name="until" value="${esc(f.until || '')}"></label>${check('latest', 'Only the latest answers')}`);
            case 'intel.groups': case 'assets.suggestions': case 'profile.details': case 'profile.activity': return '';
            case 'catalog.reference': return line(`${search('Search the reference')}${select('topic', Object.entries(TOPICS).map(([k, t]) => [k, t.label]), f.topic, 'Topic')}`);
            case 'catalog.checks': return line(`${search('Search check, CVE or category')}${select('source', [['nuclei', 'Nuclei templates'], ['nmap', 'Nmap scripts']], f.source, 'Source', 'All sources')}${check('mine', 'Only CVEs that may concern this organization')}`, isAdmin() ? button('Load Index File', 'upload_file', 'data-aem="load-catalog"') : '');
            default: return state.tab === 'intel' ? line(`${search('Search title or reason')}${sources(Object.keys(o.sources).filter(s => !LEAK_SOURCES.includes(s)))}`) : '';
        }
    }

    async function load() {
        const mine = ++turn, key = viewKey(), box = $('aem-content');
        box.classList.add('is-loading');
        if (!box.innerHTML) box.innerHTML = stateHtml('loading', 'Loading');
        try {
            const html = await VIEWS[key]();
            if (mine !== turn) return;
            box.innerHTML = html;
            picked();
        } catch (error) {
            if (mine === turn) box.innerHTML = stateHtml('error', 'This view could not be loaded', error.message, button('Try again', 'refresh', 'data-aem="reload"'));
        } finally {
            if (mine === turn) box.classList.remove('is-loading');
        }
    }
    const reload = () => { if (pane()?.style.display !== 'none' && current()) { load(); tabCounts(); } };

    /** The numbers beside the sub-tabs. They do not depend on the filters, and a problem here must not hide the list. */
    async function tabCounts() {
        const tab = state.tab, org = state.org;
        const one = { limit: 1 }, count = path => own(path).then(d => d.counts || d);
        const found = await ({
            assets: async () => { const c = await count(`/assets?${query(one)}`); return { inventory: c.tracked, review: c.pending }; },
            vulnerabilities: async () => { const [a, f] = await Promise.all([count(`/applicability?${query(one)}`), count(`/findings?${query({ ...one, group: 'vulnerability' })}`)]); return { cves: a.affected + a.review, findings: f.open }; },
            leaks: async () => { const [r, f, p] = await Promise.all([count(`/relevance?${query({ ...one, area: 'leaks', view: 'open' })}`), count(`/findings?${query({ ...one, group: 'exposure' })}`), count(`/exposures?${query({ ...one, status: 'new', latest: true })}`)]); return { records: r.open, findings: f.open, providers: p.total }; },
            intel: async () => count(`/relevance?${query({ ...one, area: 'intel' })}`),
        }[tab] || (async () => ({})))().catch(() => ({}));
        if (tab !== state.tab || org !== state.org) return;
        Object.entries(found).forEach(([k, n]) => { const el = document.querySelector(`#aem-sub [data-aem-count="${k}"]`); if (el) el.textContent = n ? number(n) : ''; });
    }

    const paged = extra => query({ ...state.filters, ...extra, limit: PAGE, offset: state.page * PAGE });
    function pager(total) {
        if (total <= PAGE) return '';
        const last = Math.ceil(total / PAGE) - 1;
        return `<div class="sigma-pagination-bar tgm-pager"><span class="sigma-pagination-info">${number(state.page * PAGE + 1)}–${number(Math.min(total, (state.page + 1) * PAGE))} of ${number(total)}</span><div class="sigma-pagination-controls">${button('Previous', 'chevron_left', `data-aem-page="${state.page - 1}" ${state.page ? '' : 'disabled'}`)}${button('Next', 'chevron_right', `data-aem-page="${state.page + 1}" ${state.page < last ? '' : 'disabled'}`)}</div></div>`;
    }
    const filtered = () => { const base = defaults(); return Object.entries({ ...base, ...state.filters }).some(([k, v]) => k !== 'sort' && k !== 'topic' && (v || '') !== (base[k] || '')); };
    const nothing = (title, text, action = '') => filtered() ? stateHtml('search', 'No match', 'Change or clear the filters.', button('Clear filters', 'close', 'data-aem="clear"')) : stateHtml('empty', title, text, action);

    // ---- Several rows at once ----
    const pick = (value, label) => `<td class="aem-pick"><input type="checkbox" data-pick="${esc(value)}" aria-label="Select ${esc(label)}"></td>`;
    const PICK_ALL = '<input type="checkbox" data-pick-all aria-label="Select all rows on this page">';
    const bulk = actions => `<div class="aem-bulk" role="group" aria-label="Selected rows"><span data-picked></span>${actions}</div>`;
    const selected = () => [...pane().querySelectorAll('[data-pick]:checked')].map(b => b.dataset.pick);
    function picked() {
        const bar = pane().querySelector('.aem-bulk');
        if (!bar) return;
        const all = pane().querySelectorAll('[data-pick]').length, n = selected().length, whose = bar.querySelector('select'), head = pane().querySelector('[data-pick-all]');
        bar.querySelector('[data-picked]').textContent = n ? `${number(n)} selected` : 'Select rows to decide on them.';
        bar.querySelectorAll('[data-bulk]').forEach(b => { b.disabled = !n || b.dataset.owner !== undefined && !whose.value; });
        head.checked = n > 0 && n === all;
        head.indeterminate = n > 0 && n < all;
    }
    const whose = `<select class="sigma-filter-select" aria-label="Owner of the selected assets"><option value="">Who owns them?</option>${OWNERS.map(([v, t]) => `<option value="${v}">${esc(t)}</option>`).join('')}</select>`;
    async function decideRows(b) {
        const rows = selected(), owner = pane().querySelector('.aem-bulk select')?.value || '', what = b.dataset.bulk, n = rows.length;
        b.disabled = true;
        try {
            if (state.tab === 'leaks') await own('/relevance/decisions', 'POST', { ids: rows.map(Number), status: what });
            else if (state.sub.assets === 'review') await own('/assets/approvals', 'POST', { ids: rows.map(Number), approval: what, ownership: what === 'approved' ? owner : '' });
            else await own('/suggestions', 'POST', { items: rows.map(r => ({ type: r.split('|')[0], value: r.slice(r.indexOf('|') + 1) })), ownership: what === 'approved' ? owner : 'excluded' });
            say(`${number(n)} ${n === 1 ? 'row' : 'rows'} decided.`);
            state.page = 0;
        } catch (error) { say(error.message, 'error'); }
        reload();
    }

    // ---- Rows that several views share ----
    const findingMarks = f => `${badge(STATUS[f.status], words(f.status))}${f.change === 'reopened' ? badge('high', 'Reopened') : ''}${f.not_observed === 1 ? badge('neutral', 'Not seen again', 'A later assessment checked this and did not report it. That alone does not prove a fix.') : ''}${f.not_observed === 2 ? badge('neutral', 'Not checked again', 'A later assessment does not name it, but does not say whether it was checked.') : ''}${f.acceptance_expired ? badge('critical', 'Acceptance expired') : ''}`;
    const findingRows = items => items.map(f => `<tr><td class="aem-main">${linkButton(`data-aem-finding="${f.id}"`, f.title)}<small>${esc([f.cve && !f.title.includes(f.cve) ? f.cve : '', state.options.categories[f.category]].filter(Boolean).join(', '))}</small></td>
        <td>${f.asset_id ? linkButton(`data-aem-asset="${f.asset_id}"`, f.asset) : muted('Whole organization')}${f.ownership === 'third_party' ? '<small>Third party</small>' : ''}</td><td>${tone(TIER, f.signals.tier)}<small class="aem-why">${esc(words(f.signals.why.join(', ')))}</small></td>
        <td>${badge(LEVEL[f.severity], words(f.severity))}</td><td>${findingMarks(f)}</td><td>${f.owner ? esc(f.owner) : muted('Nobody')}${f.due_date ? `<small class="${f.overdue ? 'aem-late' : ''}">${f.overdue ? 'Overdue since' : 'Due'} ${day(f.due_date)}</small>` : ''}</td><td>${day(f.last_seen)}${f.first_seen.slice(0, 10) === f.last_seen.slice(0, 10) ? '' : `<small>First ${day(f.first_seen)}</small>`}</td></tr>`);
    const FINDING_COLUMNS = ['Finding', 'Asset', 'Priority', 'Severity', 'Status', 'Owner', 'Last seen'];
    async function findingTable(extra, empty) {
        const d = await own(`/findings?${paged(extra)}`);
        if (d.items.length) return table(FINDING_COLUMNS, findingRows(d.items), 'aem-findings') + pager(d.total);
        const looked = d.counts.all || (await own('/imports?status=complete')).items.some(i => !['inventory', 'cyclonedx'].includes(i.format));
        return looked ? nothing(...empty) : nothing('Not assessed yet', 'No assessment result was imported, so nothing is known about exposures. An empty list here is no all-clear.', button('Import Results', 'upload_file', 'data-aem="import"'));
    }
    /** Says which sources an empty or short list does not cover. */
    function sourceNotes(sources, names) {
        if (!current().correlated_at) return alertBox('', 'info', 'The stored intelligence was not compared with this profile yet. Select Refresh Analysis.');
        const open = names.filter(n => sources[n]?.text && (sources[n].can_load || ['empty', 'stale', 'unavailable'].includes(sources[n].state)));
        return open.length ? alertBox('', 'info', open.map(n => `<strong>${esc(state.options.sources[n])}:</strong> ${esc(sources[n].text)}`).join('<br>') + (open.some(n => sources[n].can_load) ? `<div class="hd-action-row">${button('Load Breach Reports', 'download', 'data-aem="load-breaches" title="Asks Have I Been Pwned and the sources of breach news for their public lists. Nothing about the organization is sent."')}</div>` : '')) : '';
    }
    const itemMarks = i => `${i.status === 'new' ? '' : badge(i.status === 'dismissed' ? 'neutral' : 'valid', words(i.status))}${i.changed ? badge('medium', 'Stronger match', 'You decided earlier. Since then a stronger match was found.') : ''}`;
    const reasons = i => `${esc(i.matches[0]?.text || '')}${i.matches.length > 1 ? `<small>and ${number(i.matches.length - 1)} more ${i.matches.length === 2 ? 'reason' : 'reasons'}</small>` : ''}`;

    const TOPICS = {
        exposures: { label: 'Exposure categories', columns: ['Category', 'Meaning', 'Usual fix', 'How to verify'], rows: d => d.exposures.map(r => [`<strong>${esc(r.label)}</strong><small>${esc(r.group)}</small>`, esc(r.text), esc(r.fix), esc(r.verify)]) },
        states: { label: 'Applicability states', columns: ['State', 'Meaning', 'VEX state'], rows: d => d.states.map(r => [tone(STATE, r.key), esc(r.text), mono(r.vex)]) },
        assets: { label: 'Asset types', columns: ['Type', 'Meaning'], rows: d => d.assets.map(r => [`<strong>${esc(r.label)}</strong>`, esc(r.text)]) },
        imports: { label: 'Assessment sources', columns: ['Source', 'Content', 'File', 'What it does not prove'], rows: d => d.imports.map(r => [`<strong>${esc(r.label)}</strong>`, esc(r.text), esc(r.create), esc(r.limit) || muted('No limit known')]) },
        sectors: { label: 'Industries', columns: ['Industry', 'Words that name it in articles'], rows: d => d.sectors.map(r => [`<strong>${esc(words(r.key))}</strong>`, esc(r.words.join(', '))]) },
        products: { label: 'Product names', columns: ['Name used for comparison', 'Other spellings'], rows: d => d.products.map(r => [mono(r.key), esc(r.names.join(', '))]) },
    };

    const VIEWS = {
        async dashboard() {
            const d = await own('/overview'), now = d.figures, was = d.before?.figures || {}, data = Object.fromEntries(d.coverage.map(c => [c.key, c]));
            const assessed = data.assessments.state !== 'not_performed' || d.findings.all, compared = d.data.correlated_at;
            /** A zero counts only when somebody looked. Otherwise the tile says why there is no number. */
            const figure = (label, value, note, target, missing = '') => {
                const key = target.key, change = key in was ? value - was[key] : 0;
                return `<button type="button" class="aem-figure" data-aem-go="${esc(JSON.stringify(target.go))}"><span>${esc(label)}</span>${missing && !value ? `<strong class="none">${esc(missing)}</strong>` : `<strong>${number(value)}${change ? `<em title="Since ${esc(formatDate(d.before.day))}">${change > 0 ? '+' : '−'}${number(Math.abs(change))}</em>` : ''}</strong>`}<small>${esc(note)}</small></button>`;
            };
            const at = (key, ...target) => ({ key, go: target }), plan = f => ['vulnerabilities', 'findings', { group: '', ...f }];
            const setup = !d.assets.all || !compared;
            const step = (done, title, text, action) => `<li class="${done ? 'done' : ''}">${icon(done ? 'check_circle' : 'chevron_right')}<span><strong>${esc(title)}</strong><small>${esc(text)}</small></span>${done ? muted('Done') : action}</li>`;
            const o = d.organization, watch = [...d.leaks.items.filter(i => i.tier === 1), ...d.alerts].slice(0, 6);
            return `${setup ? panel('Set up this profile', `<ol class="aem-steps">${step(o.domains.length || o.networks.length, 'Name the domains and networks', 'They decide what belongs to the organization.', o.can_manage ? button('Edit Profile', 'edit', 'data-aem="edit-org"') : '')}
                    ${step(d.assets.all, 'Add the assets', 'Import a list or an assessment result, or use what MANTIS already knows.', `<span class="hd-action-row">${button('Import Results', 'upload_file', 'data-aem="import"')}${button('See Suggestions', 'search', `data-aem-go="${esc(JSON.stringify(['assets', 'suggestions']))}"`)}</span>`)}
                    ${step(compared, 'Compare them with stored intelligence', 'Select Refresh Analysis at the top. No provider is asked.', '')}</ol>`) : ''}
                <section class="sigma-panel aem-figures" aria-label="Summary">${figure('Assets', now.assets, `To review: ${number(d.assets.pending)}`, at('assets', 'assets', 'inventory'))}
                    ${figure('Internet-facing assets', now.internet, d.assets.assessable ? `${number(d.assets.assessed)} of ${number(d.assets.assessable)} assets to assess were assessed` : 'No asset to assess yet', at('internet', 'assets', 'inventory', { exposure: 'internet' }))}
                    ${figure('Affected CVEs', now.affected, `Exploited (CISA KEV): ${number(d.exploited)}`, at('affected', 'vulnerabilities', 'cves', { state: 'affected' }), data.applicability.state === 'no_data' ? 'No data' : d.data.evaluated_at ? '' : 'Not compared')}
                    ${figure('Leaks and exposed data', now.leaks, `Records: ${number(d.leaks.records.open)}, findings: ${number(d.leaks.findings.open)}`, at('leaks', 'leaks', 'records'), compared ? '' : 'Not compared')}
                    ${figure('Threat alerts', now.alerts, `Weaker matches: ${number(d.relevance.tier2)}`, at('alerts', 'intel', 'tier1'), compared ? '' : 'Not compared')}
                    ${figure('Open findings', now.open_findings, `To verify: ${number(d.findings.statuses.awaiting_verification)}`, at('open_findings', ...plan({ status: 'open' })), assessed ? '' : 'Not assessed')}
                    ${figure('Critical and high', now.severe, `Immediate: ${number(d.findings.immediate)}`, at('severe', ...plan({ status: 'open', severity: 'severe' })), assessed ? '' : 'Not assessed')}
                    ${figure('Confirmed exposures', now.confirmed, 'Checked by an analyst', at('confirmed', ...plan({ status: 'active' })), assessed ? '' : 'Not assessed')}
                    ${figure('Overdue', d.findings.overdue, 'Past the due date', at('', ...plan({ status: 'overdue' })), assessed ? '' : 'Not assessed')}
                    ${figure('Resolved', now.resolved, 'Fix verified by an analyst', at('resolved', ...plan({ status: 'resolved' })), assessed ? '' : 'Not assessed')}</section>
                <div class="aem-columns">${panel('Most urgent findings', d.urgent.length ? d.urgent.slice(0, 6).map(f => row(`data-aem-finding="${f.id}"`, f.title, [f.asset || 'Whole organization', ...f.signals.why].join(', '), tone(TIER, f.signals.tier))).join('') : `<p class="hd-muted">${assessed ? 'No open finding.' : 'No assessment was imported yet, so nothing is known.'}</p>`)}
                ${panel('Direct matches to review', watch.length ? watch.map(i => row(`data-aem-item="${i.id}"`, i.title, i.matches[0].text, `<span class="hd-muted">${esc(state.options.sources[i.source])}</span>`)).join('') : `<p class="hd-muted">${compared ? 'No direct match in the stored intelligence.' : 'The stored intelligence was not compared yet.'}</p>`)}
                ${panel('Recent changes', d.recent.length ? d.recent.slice(0, 8).map(r => row(`data-aem-${r.kind}="${r.id}"`, r.title, [r.kind === 'asset' ? 'Asset first seen' : words(r.what), r.asset, r.by].filter((x, i, all) => x && x !== r.title && all.indexOf(x) === i).join(', '), `<span class="hd-muted">${day(r.at)}</span>`)).join('') : '<p class="hd-muted">No change in the last 14 days.</p>')}
                ${panel('Data behind this page', table(['Source', 'State', 'Details'], d.coverage.map(c => `<tr><td>${linkButton(`data-aem-go="${esc(JSON.stringify([c.go]))}"`, c.label)}</td><td>${tone(DATA_STATE, c.state)}</td><td class="cm-wrap">${esc(c.text)}${c.updated_at && ['current', 'stale'].includes(c.state) ? `<small>${day(c.updated_at)}</small>` : ''}</td></tr>`), 'aem-small'))}</div>
                <p class="hd-muted aem-note">Priorities follow fixed rules: how well the CVE applies, whether the asset faces the internet, known exploitation, criticality and age of the evidence. There is no overall score.${d.before ? ` The small numbers beside the totals show the change since ${esc(formatDate(d.before.day))}.` : ''}</p>`;
        },

        async 'assets.inventory'() {
            const d = await own(`/assets?${paged({ approval: 'tracked' })}`);
            if (String(d.tags) !== String(state.tags)) { state.tags = d.tags; if ($('aem-tags')) $('aem-tags').innerHTML = tagFilter(); }
            if (!d.items.length) return nothing('No asset yet', 'Import an inventory or an assessment result, use what MANTIS already knows, or add an asset by hand.', `<span class="hd-action-row">${button('Import Results', 'upload_file', 'data-aem="import"')}${button('See Suggestions', 'search', `data-aem-go="${esc(JSON.stringify(['assets', 'suggestions']))}"`)}</span>`);
            return table(['Asset', 'Ownership', 'Exposure', 'Criticality', 'Software', 'Findings', 'Assessment', 'Last seen'], d.items.map(a => `<tr><td class="aem-main">${linkButton(`data-aem-asset="${a.id}"`, a.value)}<small>${esc([a.name, typeName(a.type)].filter(Boolean).join(', '))}</small>${a.tags.length ? `<div class="mantis-chips">${a.tags.map(t => `<span class="mantis-chip">${esc(t)}</span>`).join('')}</div>` : ''}</td>
                <td>${tone(OWNERSHIP, a.ownership)}${a.origin === 'asserted' ? '' : `<small>${esc(`Found by ${a.discovered_by}`)}</small>`}</td><td>${words(a.exposure)}${a.in_scope || ['app', 'repo', 'cloud', 'asn', 'certificate'].includes(a.type) ? '' : '<small>Outside the profile</small>'}${a.shared_network ? '<small>Shared network</small>' : ''}</td>
                <td>${badge(LEVEL[a.criticality], words(a.criticality))}</td><td class="cm-wrap">${a.technologies.slice(0, 3).map(technology).join('') || muted('None')}${a.technologies.length > 3 ? muted(`and ${a.technologies.length - 3} more`) : ''}</td>
                <td class="hd-num">${a.open_findings ? number(a.open_findings) : a.coverage === 'never' ? muted('Unknown') : '0'}</td><td>${a.coverage === 'recent' ? esc(COVERAGE.recent) : muted(COVERAGE[a.coverage])}${a.assessed_at ? `<small>${day(a.assessed_at)}</small>` : ''}</td><td>${day(a.last_seen)}${a.freshness === 'stale' ? '<small>Older than 30 days</small>' : ''}</td></tr>`), 'aem-wide') + pager(d.total);
        },
        async 'assets.review'() {
            const d = await own(`/assets?${paged({ approval: 'pending', sort: 'value' })}`);
            if (!d.items.length) return nothing('Nothing to review', 'Assets that an import finds for the first time wait here until you say whose they are.');
            return `${bulk(`${whose}${button('Approve', 'check', 'data-bulk="approved" data-owner')}${button('Exclude', 'block', 'data-bulk="excluded"')}`)}${table([PICK_ALL, 'Asset', 'Found by', 'Relation to the profile', 'Software', 'Findings', 'First seen'], d.items.map(a => `<tr>${pick(a.id, a.value)}<td class="aem-main">${linkButton(`data-aem-asset="${a.id}"`, a.value)}<small>${esc([a.name, typeName(a.type)].filter(Boolean).join(', '))}</small></td><td>${esc(a.discovered_by)}</td><td>${a.in_scope ? 'Inside the domains or networks' : muted('Outside the profile')}${a.shared_network ? '<small>Shared network, serves many customers</small>' : ''}</td>
                <td class="cm-wrap">${a.technologies.slice(0, 3).map(technology).join('') || muted('None')}</td><td class="hd-num">${number(a.open_findings)}</td><td>${day(a.first_seen)}</td></tr>`))}${pager(d.total)}`;
        },
        async 'assets.suggestions'() {
            const d = await own('/suggestions');
            const notes = `<p class="hd-muted aem-note">Names and addresses that other parts of MANTIS already stored. Nothing was scanned or requested, and a suggestion does not prove ownership.</p>${d.problems.length ? alertBox('warn', 'warning', d.problems.map(esc).join(' ')) : ''}${d.domains.length ? alertBox('', 'info', `Your assets also use ${d.domains.map(x => mono(x)).join(', ')}, which the profile does not name. ${current().can_manage ? linkButton('data-aem="edit-org"', 'Edit the profile') : ''}`) : ''}`;
            if (!current().domains.length && !current().networks.length) return notes + stateHtml('empty', 'The profile names no domain or network', 'Suggestions are found through them.', current().can_manage ? button('Edit Profile', 'edit', 'data-aem="edit-org"') : '');
            if (!d.items.length) return notes + stateHtml('empty', 'No suggestion', 'Infra Search, stealer logs and earlier results name nothing new for the domains and networks of this profile.');
            const shown = d.items.slice(state.page * PAGE, (state.page + 1) * PAGE);
            return `${notes}${bulk(`${whose}${button('Add to Inventory', 'add', 'data-bulk="approved" data-owner')}${button('Not Relevant', 'block', 'data-bulk="excluded"')}`)}${table([PICK_ALL, 'Asset', 'Relation', 'Why it is suggested', 'Last seen'], shown.map(i => `<tr>${pick(`${i.type}|${i.value}`, i.value)}<td class="aem-main">${mono(i.value)}<small>${esc(typeName(i.type))}</small></td><td>${i.scope === 'in_scope' ? badge('valid', 'Inside the profile', 'Its name or address is in the domains or networks of the profile') : badge('medium', 'Possible relationship', 'It was seen together with an asset of the profile. That does not prove ownership.')}${i.shared_network ? '<small>Shared network</small>' : ''}</td>
                <td class="cm-wrap">${i.evidence.map(e => `<span class="aem-tech"><strong>${esc(e.label)}:</strong> ${esc(e.text)}</span>`).join('')}</td><td>${day(i.last_seen)}</td></tr>`))}${pager(d.items.length)}`;
        },
        async 'assets.technologies'() {
            const d = await own(`/technologies?${paged()}`);
            return d.items.length ? table(['Product', 'Versions', 'Used by', 'Stated by', 'Last seen', ''], d.items.map(t => `<tr><td class="aem-main"><strong>${esc(product(t))}</strong><small>${esc([t.ecosystem, t.product_key.replace(/^:/, '')].filter(Boolean).join(', '))}</small></td><td class="cm-wrap">${t.versions.map(v => mono(v)).join(', ')}${t.versions.length && t.without_version ? ', ' : ''}${t.without_version ? muted(`unknown for ${number(t.without_version)}`) : ''}${t.conflict ? badge('medium', 'Differs', 'Sources report different versions for the same asset') : ''}</td>
                <td>${t.asset_count ? linkButton(`data-aem-go="${esc(JSON.stringify(['assets', 'inventory', { q: t.product }]))}"`, `${number(t.asset_count)} ${t.asset_count === 1 ? 'asset' : 'assets'}`) : ''}${t.organization_ids.length ? `<small>${t.asset_count ? 'and the whole organization' : 'Whole organization'}</small>` : ''}</td><td class="cm-wrap">${esc(t.sources.join(', '))}</td><td>${day(t.last_seen)}</td><td>${t.organization_ids.length ? button('Remove', 'delete', `data-aem-remove-tech="${t.organization_ids.join(',')}" title="Removes the entry for the whole organization. Entries of assets stay."`) : ''}</td></tr>`)) + pager(d.total)
                : nothing('No technology yet', 'Software comes from imports and from the details of an asset. Add here what the whole organization uses.');
        },

        async scanner() {
            const items = (await own(`/imports?${query(state.filters)}`)).items;
            const note = '<p class="hd-muted aem-note">Run your own authorized assessment, then import its result, or fetch issues of completed scans from Intruder. MANTIS compares results, and never scans. Requests, responses and found secrets are not stored.</p>';
            if (!items.length) return note + nothing('No assessment yet', 'Start with an inventory file, so that later results can be compared with it.', button('Import Results', 'upload_file', 'data-aem="import"'));
            const shown = items.slice(state.page * PAGE, (state.page + 1) * PAGE), s = (i, k) => i.stats[k] || 0;
            return note + table(['Assessment', 'Source', 'Covered', 'New', 'Known', 'Reopened', 'Not seen again', 'Assessed', 'Imported', 'Result'], shown.map(i => `<tr><td class="aem-main">${linkButton(`data-aem-import="${i.id}"`, i.name || i.filename)}<small>${esc(i.name === i.filename ? '' : i.filename)}</small></td><td>${esc(i.tool || formatName(i.format))}</td>
                <td class="cm-wrap">${i.status === 'failed' ? muted('Nothing') : `${esc(i.coverage.assets === undefined ? 'Not recorded' : `${number(i.coverage.assets)} ${i.coverage.assets === 1 ? 'asset' : 'assets'}`)}${i.coverage.ports ? `<small>Ports ${esc(i.coverage.ports)}</small>` : ''}`}</td>${['new findings', 'known findings', 'reopened findings', 'not seen again'].map(k => `<td class="hd-num">${i.status === 'failed' ? muted('–') : number(s(i, k))}</td>`).join('')}
                <td>${i.finished_at ? day(i.finished_at) : muted('Not stated')}</td><td>${day(i.imported_at)}<small>${esc(i.imported_by)}</small></td><td>${i.status === 'failed' ? badge('critical', 'Failed') : s(i, 'rejected') ? badge('medium', 'With rejected rows') : badge('valid', 'Imported')}</td></tr>`), 'aem-wide') + pager(items.length);
        },

        async 'vulnerabilities.cves'() {
            const d = await own(`/applicability?${paged()}`);
            return `${d.ready ? '' : alertBox('warn', 'warning', 'Vulnerability Intel is still being read or has no data. Severity and threat activity are missing.')}${d.items.length ? table(['CVE', 'Asset', 'Product and version', 'Applicability', 'Threat', 'Evidence', 'Finding'], d.items.map(r => `<tr><td class="aem-main">${linkButton(`data-aem-cve="${r.id}"`, r.cve)}<small>${esc(r.intel.title || '')}</small></td>
                <td>${r.asset_id ? linkButton(`data-aem-asset="${r.asset_id}"`, r.asset) : muted('Whole organization')}${r.ownership === 'third_party' ? '<small>Third party</small>' : ''}</td><td>${r.product ? technology(r) : muted('Reported by a check')}</td><td class="cm-wrap aem-reason">${tone(STATE, r.state)}${r.override_state ? badge('neutral', 'Decided', `By ${r.override_by}`) : ''}<small>${esc(r.override_note || r.basis.join(' '))}${r.versions_known ? '' : ` ${linkButton(`data-aem-nvd="${esc(r.cve)}" title="Asks NVD for the affected versions of this CVE. Nothing about the organization is sent."`, 'Load versions from NVD')}`}</small></td>
                <td class="aem-threat">${threat(r.intel)}</td><td>${esc(words(r.source || 'Check result'))}<small>${span(r.first_seen, r.last_seen)}</small></td><td>${r.finding_id ? `${linkButton(`data-aem-finding="${r.finding_id}"`, words(r.finding_status))}` : muted('None')}</td></tr>`), 'aem-wide') + pager(d.total)
                : d.ready && current().evaluated_at && !filtered() ? stateHtml('empty', 'No CVE fits the recorded software', 'This covers only software with a known product name. Assets without software were not compared.') : nothing('Not compared yet', 'Add software with vendor, product and version to the assets, then select Refresh Analysis.')}`;
        },
        'vulnerabilities.findings': () => findingTable({}, ['No finding', 'Findings come from imported results and from the comparison of your software with known vulnerabilities.', button('Import Results', 'upload_file', 'data-aem="import"')]),

        async 'leaks.records'() {
            const d = await own(`/relevance?${paged({ area: 'leaks' })}`), open = ['open', 'tier1'].includes(state.filters.view);
            const notes = `<p class="hd-muted aem-note">References to records of other modules. Passwords stay there, accounts are masked, and no login is ever tested. Breach list: <a class="tgm-link" href="https://haveibeenpwned.com" target="_blank" rel="noopener noreferrer">Have I Been Pwned</a> (CC BY 4.0).</p>${sourceNotes(d.sources, LEAK_SOURCES)}`;
            if (!d.items.length) return notes + nothing('No record', current().correlated_at ? 'The stored records name neither the domains nor the names of this profile. That does not prove that nothing leaked.' : 'Select Refresh Analysis to compare the stored records with this profile.');
            return `${notes}${open ? bulk(`${button('Confirm', 'check', 'data-bulk="confirmed"')}${button('Dismiss', 'close', 'data-bulk="dismissed"')}`) : ''}${table([...(open ? [PICK_ALL] : []), 'Record', 'Source', 'Relation', 'Why it matters here', 'Last reported', 'Review'], d.items.map(i => `<tr>${open ? pick(i.id, i.title) : ''}<td class="aem-main">${linkButton(`data-aem-item="${i.id}"`, i.title)}</td><td>${esc(state.options.sources[i.source])}</td><td>${i.tier === 1 ? badge('high', 'Direct match') : badge('neutral', 'Possible')}</td>
                <td class="cm-wrap">${reasons(i)}</td><td>${day(i.published_at)}</td><td>${itemMarks(i) || muted('Open')}${i.reviewed_by ? `<small>${esc(i.reviewed_by)}</small>` : ''}${i.finding_id ? `<small>${linkButton(`data-aem-finding="${i.finding_id}"`, 'Finding')}</small>` : ''}</td></tr>`))}${pager(d.total)}`;
        },
        async 'leaks.providers'() {
            const [p, d] = await Promise.all([own('/exposures/providers'), own(`/exposures?${paged()}`)]), rows_ = p.items.filter(x => x.area === 'leaks');
            const assets = [...new Map(rows_.flatMap(x => x.assets).filter(a => a.check).map(a => [a.id, { id: a.id, value: a.value }])).values()];
            if (String(assets.map(a => a.id)) !== String(state.checked.map(a => a.id))) { state.checked = assets; if ($('aem-checked')) $('aem-checked').innerHTML = checkedFilter(); }
            const last = x => {
                const failed = x.assets.filter(a => a.check && ['failed', 'not_found', 'ambiguous', 'not_monitored'].includes(a.check.state)), first = failed[0];
                return `${x.last_checked ? day(x.last_checked) : muted('Never checked')}${first ? `<small>${failed.length > 1 ? `${number(failed.length)} without an answer. ` : ''}${esc(first.value)}: ${esc(first.check.note)}</small>` : ''}`;
            };
            const none = { domain: 'No approved domain of the profile', cloud: 'No approved storage asset', repo: 'No approved repository' };
            return `<p class="hd-muted aem-note">What providers report about approved assets. Each request follows a click. A report is an external observation and not a finding, and a zero proves neither safety nor a fix.</p>
                ${table(['Provider', 'State', 'Checked assets', 'Last check', 'What it gives', ''], rows_.map(x => `<tr><td class="aem-main"><strong class="provider-with-logo">${window.MantisProviderLogo(x.provider, 'cloud')}${esc(x.label)}</strong>${x.source ? `<small>${x.source === 'shared' ? 'Shared credentials' : 'Your credentials'}</small>` : ''}</td><td>${tone(PROVIDER_STATE, x.state)}</td><td>${x.assets.length ? `${number(x.checked)} of ${number(x.assets.length)}` : muted(none[x.asset_types[0]])}</td><td class="cm-wrap">${x.state === 'not_configured' ? muted('Never checked') : last(x)}</td><td class="cm-wrap">${esc(x.gives)}</td>
                    <td>${x.state === 'not_configured' ? button('Add Key', 'key', 'data-aem="api-keys" data-aem-check') : button('Check', 'search', `data-aem-check="${x.provider}" ${x.assets.length ? '' : 'disabled'}`)}</td></tr>`), 'aem-providers')}
                ${section('Observations', d.items.length ? table(['Retrieved', 'Provider', 'Asset', 'Observation', 'Previous', 'Review'], d.items.map(i => `<tr><td>${linkButton(`data-aem-exposure="${i.id}"`, formatDate(i.retrieved_at))}${i.stale ? badge('medium', 'Stale', 'Older than 30 days') : ''}<small>${esc(i.retrieved_by)}</small></td><td><span class="provider-with-logo">${window.MantisProviderLogo(i.provider, 'cloud')}${esc(i.provider_label)}</span></td><td>${linkButton(`data-aem-asset="${i.asset_id}"`, i.asset)}</td>
                    <td class="cm-wrap">${answerHtml(i)}${i.partial ? badge('medium', 'Partial results', i.partial) : ''}</td><td>${i.previous ? `${esc(brief(i.previous.result))}<small>${day(i.previous.retrieved_at)}</small>` : muted('None')}</td><td>${tone({ new: ['neutral', 'To review'], confirmed: ['valid', 'Confirmed'], dismissed: ['neutral', 'Dismissed'] }, i.status)}${i.finding_id ? `<small>${linkButton(`data-aem-finding="${i.finding_id}"`, 'Finding')}</small>` : ''}</td></tr>`), 'aem-observed') + pager(d.total)
                    : nothing('Never checked', 'Choose Check for a provider. Nothing is requested before.'), d.hidden ? `${number(d.hidden)} ${d.hidden === 1 ? 'observation is' : 'observations are'} not shown, because other credentials were used or the key was replaced.` : '')}`;
        },
        'leaks.findings': () => findingTable({ group: 'exposure' }, ['No exposed data', 'Open databases, files, backups and secrets from imported results appear here, and leak records that you turned into findings.']),

        'intel.tier1': () => intelTable('tier1', ['No open alert', 'Alerts are exact matches: a CVE of your software, your domain or name, or a malicious package you use.']),
        'intel.tier2': () => intelTable('tier2', ['Nothing to review', 'Weaker matches appear here, such as your industry together with your country. They do not say that the organization is a target.']),
        'intel.reviewed': () => intelTable('reviewed', ['Nothing reviewed yet', 'Items you decided on appear here.']),
        async 'intel.groups'() {
            const d = await own('/threat-context');
            const note = '<p class="hd-muted aem-note">Background from Threat Knowledge: groups that sources connect with attacks on this country. This is no sign that the organization is a target, and it creates no alert.</p>';
            if (d.state === 'not_needed') return note + stateHtml('empty', 'The profile names no country', d.text || 'Add a country to see this list.', current().can_manage ? button('Edit Profile', 'edit', 'data-aem="edit-org"') : '');
            if (!d.items.length) return note + stateHtml(d.state === 'unavailable' ? 'error' : 'empty', d.state === 'unavailable' ? 'Threat Knowledge could not be read' : 'No group listed', d.text || `The stored sources name no group for ${d.country}.`);
            return `${note}${table(['Group', 'Industry', 'Summary', 'Source'], d.items.map(i => `<tr><td class="aem-main">${linkButton(`data-aem-group="${esc(i.name)}"`, i.name)}</td><td class="cm-wrap">${esc(i.sectors) || muted('Not stated')}${i.sector_match ? `<small>Includes ${esc(d.sector)}</small>` : ''}</td><td class="cm-wrap">${esc(i.summary)}</td><td>${i.url ? link(i.url, i.source) : esc(i.source)}</td></tr>`))}${d.total > d.items.length ? `<p class="hd-muted">${number(d.items.length)} of ${number(d.total)} groups. Country Threat Landscape shows all.</p>` : ''}`;
        },

        async 'catalog.reference'() {
            state.reference ||= await api('/reference');
            const topic = TOPICS[state.filters.topic] || TOPICS.exposures, q = (state.filters.q || '').toLowerCase(), plain = html => html.replace(/<[^>]*>/g, ' ').toLowerCase();
            const rows = topic.rows(state.reference).filter(cells => !q || cells.some(c => plain(c).includes(q)));
            return `<p class="hd-muted aem-note">The words this workspace uses. They are the same for every profile.</p>${rows.length ? table(topic.columns, rows.map(cells => `<tr>${cells.map((c, i) => `<td class="${i ? 'cm-wrap' : 'aem-main'}">${c}</td>`).join('')}</tr>`)) : nothing('Nothing listed', '')}`;
        },
        async 'catalog.checks'() {
            const { mine, ...rest } = state.filters, d = await api(`/catalog?${query({ ...rest, org_id: mine ? state.org : '', limit: PAGE, offset: state.page * PAGE })}`);
            const known = Object.entries(d.sources).map(([k, s]) => `${k === 'nuclei' ? 'Nuclei templates (MIT license)' : 'Nmap scripts (documentation links only)'}: ${number(s.entries)} entries, loaded ${formatDate(s.imported_at)}`).join('. ');
            return `<p class="hd-muted aem-note">${esc(known ? `${known}. ` : '')}Descriptions of public checks. MANTIS neither stores nor runs them.</p>${d.items.length ? table(['Check', 'Source', 'Severity', 'Categories', 'Documentation'], d.items.map(c => `<tr><td class="aem-main"><strong>${esc(c.title || c.name)}</strong><small>${esc(c.name)}</small></td><td>${c.source === 'nuclei' ? 'Nuclei' : 'Nmap'}</td><td>${c.severity ? badge(LEVEL[c.severity] || 'neutral', words(c.severity)) : muted('Not stated')}</td>
                <td class="cm-wrap">${esc(c.categories.join(', '))}${c.careful.length ? ` ${badge('high', 'Can disturb systems', `Category: ${c.careful.join(', ')}`)}` : ''}</td><td>${link(c.url, 'Open')}</td></tr>`)) + pager(d.total) : nothing('No index loaded', isAdmin() ? 'Load cves.json from the nuclei-templates repository, or script.db from an installed Nmap.' : 'An administrator can load the index files.')}`;
        },

        async 'profile.details'() {
            const o = current();
            return `<div class="aem-columns">${panel('Organization', facts([['Name', esc(o.name)], ['Other names', chips(o.aliases)], ['Industry', esc(o.sector) || muted('Not set')], ['Country', countries(o.country) || muted('Not set')], ['Other countries', countries(o.regions) || muted('None')], ['Interests', chips(o.interests)], ['Notes', o.notes ? `<span class="kb-text">${esc(o.notes)}</span>` : '']]),
                o.can_manage ? button('Edit Profile', 'edit', 'data-aem="edit-org"') : '')}
                ${panel('Scope', `${facts([['Domains', chips(o.domains)], ['Networks', chips(o.networks)]])}<p class="hd-muted">They mark which assets belong to the organization, and find it in articles, claims and leaks.</p>`)}
                ${panel('Related parties', `${facts([['Subsidiaries', chips(o.subsidiaries)], ['Vendors to watch', chips(o.vendors)]])}<p class="hd-muted">News about them is shown as related. Their assets never count as owned by the organization.</p>`)}
                ${panel('Access', `${facts([['Kind', o.is_lab ? 'Lab or fictional' : 'Organization'], ['Visible to', o.is_shared ? 'Everybody on this server' : 'Owner and administrators'], ['Owner', esc(o.owner_name)], ['Created', day(o.created_at)]])}<div class="hd-action-row">${button('New Profile', 'add', 'data-aem="new-org"')}${o.can_manage ? button('Delete Profile', 'delete', 'data-aem="delete-org"') : ''}</div>`)}</div>`;
        },
        async 'profile.activity'() {
            const d = await own(`/audit?${query({ limit: PAGE, offset: state.page * PAGE })}`);
            const detail = e => Object.entries(e.details).filter(([, v]) => v !== '' && v !== null && !(Array.isArray(v) && !v.length)).map(([k, v]) => `${words(k)}: ${[v].flat().map(x => typeof x === 'boolean' ? (x ? 'yes' : 'no') : String(x).replace(/_/g, ' ')).join(', ')}`).join('. ');
            return d.items.length ? table(['Time', 'Person', 'Action', 'Details'], d.items.map(e => `<tr><td>${esc(formatDate(e.created_at))}</td><td>${esc(e.username)}</td><td>${esc(`${words(e.action)} ${words(e.entity).toLowerCase()}${e.entity_id ? ` ${e.entity_id}` : ''}`)}</td><td class="cm-wrap">${esc(detail(e))}</td></tr>`)) + pager(d.total) : stateHtml('empty', 'No activity yet', 'Changes of people appear here.');
        },
    };

    const formatName = key => state.options.formats[key] || state.options.api_formats[key] || words(key);
    /** An answer in a few words. Figures of one answer count different things, so they are never added. */
    const brief = r => 'present' in r ? (r.present ? 'Listed' : 'Not listed') : r.figures.map(f => `${f.label}: ${number(f.count)}`).join(', ');
    const answerHtml = i => 'present' in i.result ? `<strong>${esc(i.metric)}</strong><small>${i.result.present ? 'Yes' : 'No, which does not show that nothing leaked'}</small>`
        : `<strong>${esc(i.metric)}</strong>${i.zero ? '<small>Zero reported matches</small>' : i.result.figures.map(f => `<small>${f.label === i.metric ? '' : `${esc(f.label)}: `}<b>${number(f.count)}</b></small>`).join('')}`;

    async function intelTable(view, empty) {
        const d = await own(`/relevance?${paged({ view, area: 'intel' })}`), done = view === 'reviewed';
        return `${sourceNotes(d.sources, Object.keys(d.sources))}${d.items.length ? table(['Title', 'Source', 'Why it matters here', 'Date', done ? 'Decision' : ''], d.items.map(i => `<tr><td class="aem-main">${linkButton(`data-aem-item="${i.id}"`, i.title)}${done ? '' : itemMarks(i)}</td><td>${esc(state.options.sources[i.source])}</td>
            <td class="cm-wrap">${reasons(i)}</td><td>${day(i.published_at)}</td><td>${done ? `${itemMarks(i)}<small>${esc(i.reviewed_by)}</small>` : button('Dismiss', 'close', `data-aem-dismiss="${i.id}"`)}</td></tr>`), 'aem-relevance') + pager(d.total) : nothing(...empty)}`;
    }

    // ---- Forms ----
    function editOrg(org) {
        const o = org || { aliases: [], regions: [], domains: [], networks: [], interests: [], subsidiaries: [], vendors: [] }, many = (name, label, hint) => field(label, area(name, o[name].join('\n'), 'rows="3" spellcheck="false"'), hint);
        const extra = o.subsidiaries.length || o.vendors.length || o.regions.length || o.interests.length || o.notes || o.is_lab || o.is_shared;
        formModal({
            title: org ? 'Edit Profile' : 'New Profile', save: org ? 'Save' : 'Create', wide: true,
            fields: `${field('Name', input('name', o.name || '', 'required minlength="2" maxlength="200"'))}${many('aliases', 'Other names', 'One in each line. Used to find the organization in articles.')}
                ${field('Country', input('country', o.country || '', 'maxlength="120"'))}${field('Industry', input('sector', o.sector || '', 'list="aem-sectors" maxlength="120"') + `<datalist id="aem-sectors">${state.options.sectors.map(s => `<option value="${esc(words(s))}">`).join('')}</datalist>`)}
                ${many('domains', 'Domains', 'One in each line, such as example.com. Subdomains are included.')}${many('networks', 'IP addresses and networks', 'One in each line, such as 203.0.113.0/28')}
                <details class="wide" ${extra ? 'open' : ''}><summary>Optional details</summary><div class="aem-form">${many('subsidiaries', 'Subsidiaries', 'One in each line')}${many('vendors', 'Vendors to watch', 'One in each line. Breaches at these companies are shown as related, not as yours.')}${many('regions', 'Other countries', 'One in each line')}${many('interests', 'Interests', 'One in each line, such as edge appliances')}${field('Notes', area('notes', o.notes || ''), '', true)}
                <label class="hd-check wide"><input type="checkbox" name="is_lab" ${o.is_lab ? 'checked' : ''}> Lab or fictional organization</label><label class="hd-check wide"><input type="checkbox" name="is_shared" ${o.is_shared ? 'checked' : ''}> Share with everybody on this server, who can then also change assets and findings</label></div></details>`,
            async send(v) {
                for (const name of ['aliases', 'regions', 'domains', 'networks', 'interests', 'subsidiaries', 'vendors']) v[name] = lines(v[name]);
                const saved = await api(org ? `/orgs/${org.id}` : '/orgs', org ? 'PUT' : 'POST', { ...v, expected: org?.updated_at });
                if (!org) Object.assign(state, { org: saved.id, tab: 'dashboard', filters: {}, page: 0, tags: [] });
                await open();
            },
        });
    }

    const techFields = `${field('Vendor', input('vendor', '', 'maxlength="200" placeholder="Palo Alto Networks"'))}${field('Product', input('product', '', 'maxlength="200" placeholder="PAN-OS"'))}${field('Version', input('version', '', 'maxlength="80"'), 'As the product shows it, with the build of a Linux distribution')}${field('CPE name', input('cpe', '', 'maxlength="300"'), 'Optional')}`;
    const levels = value => select('criticality', state.options.levels, value, 'Criticality'), exposures = value => select('exposure', state.options.exposures, value, 'Exposure');
    const platforms = value => select('platform', state.options.platforms.map(p => [p, p === 'macos' ? 'macOS' : words(p) || 'Unknown']), value, 'Platform');
    const ownerships = value => select('ownership', state.options.ownership.map(o => [o, OWNERSHIP[o][1]]), value, 'Ownership');
    const splitTags = v => ({ ...v, tags: v.tags.split(',').map(t => t.trim()).filter(Boolean) });
    const addAsset = () => formModal({
        title: 'Add Asset', save: 'Add', wide: true,
        fields: `${field('Address or name', input('value', '', 'required maxlength="500" placeholder="vpn.example.com"'), 'A domain, IP address, network, URL, repository or application')}${field('Type', select('type', state.options.asset_types.map(t => [t, typeName(t)]), '', 'Type', 'Recognize automatically'))}${field('Ownership', ownerships('owned'))}${field('Criticality', levels('medium'))}${field('Exposure', exposures('unknown'))}${field('Operating system', platforms(''))}${field('Responsible person or team', input('owner', '', 'maxlength="200"'))}${field('Tags', input('tags', '', 'maxlength="400"'), 'Separated by commas')}<h4 class="mantis-section wide">Software, optional</h4>${techFields}`,
        async send(v) { const made = await own('/assets', 'POST', splitTags(v)); say(made.new ? 'The asset was added.' : 'The asset was already known and has been updated.'); reload(); },
    });
    const addTech = (assetId = null) => formModal({
        title: assetId ? 'Add Software' : 'Add Technology of the Organization', save: 'Add', fields: `${techFields}${field('Package registry', input('ecosystem', '', 'maxlength="40" placeholder="npm"'), 'Only for packages, such as npm or PyPI. They are compared with known malicious packages.')}`,
        async send(v) { await own('/technologies', 'POST', { ...v, asset_id: assetId }); reload(); if (assetId) setTimeout(() => openAsset(assetId)); },
    });
    function addFinding() {
        const leak = state.tab === 'leaks', o = state.options, groups = Object.entries(o.categories).filter(([k]) => o.exposed_data.includes(k) === leak);
        const box = formModal({
            title: 'Add Finding', save: 'Add', fields: `${field('Title', input('title', '', 'required minlength="3" maxlength="300"'), '', true)}${field('Category', select('category', groups, leak ? 'sensitive_file_exposure' : 'configuration_weakness', 'Category'))}${field('Severity', select('severity', o.severities, 'medium', 'Severity'))}${leak ? '' : field('CVE', input('cve', '', 'maxlength="20" placeholder="CVE-2026-0001"'), 'Optional')}<div class="aem-field"><span>Asset</span><div data-asset></div><small>Optional. Leave it empty for the whole organization.</small></div>${field('Recommended action', area('recommended_action'), leak ? 'Do not paste passwords, keys or personal data.' : '', true)}`,
            async send(v) { await own('/findings', 'POST', { ...v, asset_id: chosen.value?.id || null }); reload(); },
        });
        const chosen = window.CaseTools.searchSelect(box.querySelector('[data-asset]'), {
            placeholder: 'Search asset', label: 'Asset', empty: 'No asset matches.', text: a => a.value, row: a => `<span class="cm-option"><strong>${esc(a.value)}</strong><small>${esc(typeName(a.type))}</small></span>`,
            find: async q => own(`/assets?${query({ q, limit: 20 })}`),
        });
    }

    const HINTS = {
        inventory: 'CSV or JSON. Columns: type, value, name, criticality, exposure, platform, owner, ownership, tags, vendor, product, version, cpe, ecosystem. Only value is needed.',
        nmap: 'Create it with nmap -oX, with -sV for versions. New addresses wait for review.', nuclei: 'Create it with nuclei -jsonl. New addresses wait for review.',
        findings: 'CSV or JSON of any other scanner, with an asset and a title or CVE in each row. The CSV exports of Nessus and Greenbone work without changes.',
        sarif: 'Result format of many code, secret and configuration scanners.', cyclonedx: 'The software components of one asset, in JSON.',
    };
    function importResults() {
        const box = formModal({
            title: 'Import Results', save: 'Import', fields: `${field('File, up to 25 MB', '<input type="file" class="hd-input" name="file" required>', '', true)}${field('Format', select('format', Object.entries(state.options.formats), 'inventory', 'Format'))}${field('Name', input('name', '', 'maxlength="200" placeholder="Perimeter scan"'), 'Optional. The file name is used otherwise.')}
                <div class="wide" data-target hidden>${field('Asset of the results', input('target', '', 'maxlength="500" placeholder="acme/web-portal"'), 'The repository or application that these results describe.')}</div><p class="wide hd-muted" data-hint></p>`,
            async send(_, form) {
                const done = await getJson(`/api/aem/orgs/${state.org}/imports`, { method: 'POST', body: new FormData(form) }).catch(error => { if (state.tab === 'scanner') reload(); throw error; });
                say(done.already_imported ? 'This file was imported before. Nothing changed.' : 'The file was imported.', done.already_imported ? 'info' : 'success');
                if (state.tab === 'scanner') reload(); else go('scanner');
                setTimeout(() => openImport(done.id));
            },
        });
        const format = box.querySelector('[name="format"]');
        const show = () => { box.querySelector('[data-hint]').textContent = HINTS[format.value]; box.querySelector('[data-target]').hidden = !['sarif', 'cyclonedx'].includes(format.value); };
        format.addEventListener('change', show);
        box.querySelector('[name="file"]').addEventListener('change', event => {
            const guess = [[/\.xml$/i, 'nmap'], [/\.jsonl$/i, 'nuclei'], [/\.sarif(\.json)?$/i, 'sarif'], [/\.cdx\.json$/i, 'cyclonedx']].find(([p]) => p.test(event.target.files[0]?.name || ''))?.[1];
            if (guess) { format.value = guess; show(); }
        });
        show();
    }
    // ---- Provider checks ----
    /** The person chooses the assets. The dialog says what is asked and what it costs before anything is sent. */
    async function askProvider(name, b) {
        b.disabled = true;
        let p;
        try { p = (await own('/exposures/providers')).items.find(x => x.provider === name); } catch (error) { say(error.message, 'error'); } finally { b.disabled = false; }
        if (!p) return;
        if (p.state === 'not_configured') { say(`Add a key for ${p.label} in Settings, API Keys.`, 'info'); return window.openSettingsSection?.('api'); }
        if (!p.assets.length) return say(`${p.label} needs an approved asset of the organization that the profile covers.`, 'info');
        const fetched = ['gitguardian', 'intruder'].includes(name), box = formModal({
            title: fetched ? `Fetch from ${p.label}` : `Check with ${p.label}`, save: fetched ? 'Fetch' : 'Check', wide: true,
            fields: `<div class="wide aem-ask"><p>${esc(p.gives)}</p><p class="hd-muted">Uses ${esc(p.cost)}. Only the names of the selected assets are sent, with ${p.source === 'shared' ? 'the shared credentials of this server. Everyone who may use them can see the answer.' : 'your credentials. Only you can see the answer.'}${fetched ? ' Reports become findings with the status New, which everyone who can open this profile sees.' : ''}</p>${p.state === 'available' || p.state === 'unverified' ? '' : alertBox('warn', 'warning', `Last known state: ${esc(PROVIDER_STATE[p.state][1])}.`)}</div>
                <fieldset class="wide aem-choose"><legend>Approved assets, up to ${number(p.most)} at a time</legend>${p.assets.map((a, n) => `<label class="hd-check"><input type="checkbox" name="asset-${a.id}" ${p.assets.length <= p.most && n < p.most ? 'checked' : ''}> <span>${mono(a.value)} ${muted(a.check ? `${CHECK_STATE[a.check.state][1]}, ${formatDate(a.check.checked_at.slice(0, 10))}` : 'Never checked')}</span></label>`).join('')}</fieldset>`,
            async send(v) {
                const ids = Object.entries(v).filter(([k, on]) => on && k.startsWith('asset-')).map(([k]) => Number(k.slice(6)));
                if (!ids.length || ids.length > p.most) throw new Error(`Select 1 to ${p.most} assets.`);
                const done = await own('/exposures/check', 'POST', { provider: name, asset_ids: ids });
                reload();
                if (done.import_id && done.results.every(r => r.state === 'complete')) { say(`The answer of ${p.label} was saved.`); return void setTimeout(() => openImport(done.import_id)); }
                if (done.results.every(r => r.state === 'complete')) return say(`${p.label} answered. The observation was saved.`);
                setTimeout(() => {
                    const modal = openModal({ title: `Answer of ${p.label}`, body: `${table(['Asset', 'Result', 'Note'], done.results.map(r => `<tr><td class="aem-main">${r.asset ? mono(r.asset) : 'All selected assets'}</td><td>${tone(CHECK_STATE, r.state)}</td><td class="cm-wrap">${esc(r.note)}</td></tr>`), 'aem-small')}<p class="hd-muted">Earlier observations stay.</p>`, footer: `${done.import_id ? button('Open Assessment', 'upload_file', `data-aem-import="${done.import_id}"`) : ''}<button type="button" class="sigma-btn-secondary hd-small" data-modal-close>Close</button>` });
                    modal.dataset.aiWithheld = '';
                });
            },
        });
        box.querySelector('[type="submit"]').title = p.cost;
    }
    async function openExposure(id) {
        const base = `/exposures/${id}`, box = await detail(base, i => {
            const r = i.result, failed = i.last_check?.state === 'failed' ? i.last_check : null, summary = i.type === 'remediation_summary';
            const figures = r.figures ? facts(r.figures.map(f => [f.label, `<b>${number(f.count)}</b>`])) : '';
            return {
                title: `${i.provider_label}: ${i.asset}`, tag: `${badge('neutral', 'External observation')}${i.status === 'new' ? '' : badge(i.status === 'confirmed' ? 'valid' : 'neutral', words(i.status))}${i.stale ? badge('medium', 'Stale', 'Older than 30 days') : ''}`,
                body: `${failed ? alertBox('warn', 'warning', `The last request on ${esc(formatDate(failed.checked_at))} failed. ${esc(failed.note)} This earlier observation stays.`) : ''}${i.partial ? alertBox('warn', 'info', esc(i.partial)) : ''}
                    ${facts([['Asked about', linkButton(`data-aem-asset="${i.asset_id}"`, i.asset)], ['Observation', esc(i.metric)], ['Listed', 'present' in r ? (r.present ? 'Yes' : 'No') : ''], ['Retrieved', `${esc(formatDate(i.retrieved_at))} by ${esc(i.retrieved_by)}`], ['Newest entry added', r.added_last ? day(r.added_last) : ''], ['Previous answer', i.previous ? `${esc(brief(i.previous.result))} ${muted(formatDate(i.previous.retrieved_at))}` : muted('None')], ['Cases', caseLinks(i.cases)]])}${figures ? section('Figures of the provider', figures, i.zero ? 'Zero reported matches. The provider can miss data, so this proves neither safety nor a fix.' : 'They count entries in the index of the provider, not accounts or incidents. Entries can repeat and be old.') : ''}
                    ${r.buckets?.length ? section('Index entry', table(['Storage', 'Files in the index'], r.buckets.map(x => `<tr><td class="aem-main">${mono(x.name)}</td><td class="hd-num">${number(x.files)}</td></tr>`), 'aem-small'), 'The index does not say whether the storage is public now. Check it in the cloud account.') : ''}
                    ${r.sources?.length ? section('Sources named by the provider', table(['Source', 'Entries'], r.sources.map(x => `<tr><td class="aem-main">${esc(x.name)}</td><td class="hd-num">${number(x.count)}</td></tr>`), 'aem-small'), r.source_total > r.sources.length ? `${number(r.sources.length)} of ${number(r.source_total)} shown.` : '') : ''}
                    ${section('Earlier answers', table(['Retrieved', 'Answer'], i.history.map(h => `<tr><td>${esc(formatDate(h.retrieved_at))}</td><td class="cm-wrap">${esc(brief(h.result))}${h.partial ? ` ${muted('partial')}` : ''}</td></tr>`), 'aem-small'), 'Only answers of the same provider to the same question for this asset, read with the same credentials.')}
                    ${field('Note', area('note', i.note, 'rows="2" maxlength="2000" id="aem-exposure-note"'), i.reviewed_by ? `Decided by ${i.reviewed_by}, ${formatDate(i.reviewed_at)}` : 'Saved with your decision.')}`,
                footer: `${button('Delete', 'delete', 'data-set="delete"')}${i.status === 'new' ? '' : button('Reopen', 'undo', 'data-set="new"')}${i.status === 'dismissed' ? '' : button('Dismiss', 'close', 'data-set="dismissed"')}${i.status === 'confirmed' ? button('Add to Case', 'folder_managed', 'data-set="case"') : button('Confirm', 'check', 'data-set="confirmed"')}${i.finding_id ? button('Open Finding', 'bug_report', `data-aem-finding="${i.finding_id}"`) : summary ? button('Open Findings', 'bug_report', 'data-set="findings"') : i.zero ? '' : button('Create Finding', 'add', 'data-set="finding"', 'primary')}`,
            };
        });
        box.addEventListener('click', async event => {
            const to = event.target.closest('[data-set]')?.dataset.set;
            if (!to) return;
            if (to === 'case') return addToCase(base, 'Add Observation to Case').catch(error => box.aemSay(error.message));
            if (to === 'findings') { box.mantisClose(true); return go('leaks', 'findings', { status: 'open', category: 'secret_exposure' }); }
            if (to === 'delete') {
                if (!await window.mantisConfirm({ title: 'Delete observation', message: 'This removes the saved answer. A finding made from it stays.', confirmText: 'Delete', danger: true })) return;
                try { await own(base, 'DELETE'); box.mantisClose(true); reload(); } catch (error) { box.aemSay(error.message); }
                return;
            }
            const note = box.querySelector('#aem-exposure-note').value;
            box.aemDo(() => to === 'finding' ? own(`${base}/create-finding`, 'POST', {}) : own(base, 'PATCH', { status: to, note }), to === 'finding' ? 'The finding was created.' : '');
        });
    }

    const loadCatalog = () => formModal({
        title: 'Load Index File', save: 'Load', fields: `${field('Source', select('source', [['nuclei', 'cves.json of nuclei-templates'], ['nmap', 'script.db of an installed Nmap']], 'nuclei', 'Source'), '', true)}${field('File, up to 50 MB', '<input type="file" class="hd-input" name="file" required>', 'Replaces the earlier entries of this source.', true)}`,
        async send(_, form) { const r = await getJson('/api/aem/catalog', { method: 'POST', body: new FormData(form) }); say(`${number(r.entries)} entries loaded.`); reload(); },
    });

    // ---- Dialogs with one record ----
    async function detail(path, build) {
        const who = person, box = openModal({ title: 'Loading', body: stateHtml('loading', 'Loading') });
        box.classList.add('mantis-modal-wide');
        box.dataset.aiWithheld = '';
        const fill = data => {
            const { title, tag = '', body, footer = '', then } = build(data, box);
            box.querySelector('h3').textContent = title;
            box.querySelector('[role="dialog"]').setAttribute('aria-label', title);
            box.querySelector('.mantis-modal-tag')?.remove();
            if (tag) box.querySelector('h3').insertAdjacentHTML('afterend', `<span class="mantis-modal-tag mantis-chips">${tag}</span>`);
            box.querySelector('.mantis-modal-body').innerHTML = `${problemBox}${body}`;
            box.querySelector('.sigma-modal-footer')?.remove();
            if (footer) box.querySelector('.mantis-modal-box').insertAdjacentHTML('beforeend', `<div class="sigma-modal-footer">${footer}</div>`);
            then?.();
        };
        const complain = text => { const problem = box.querySelector('.aem-problem'); if (problem) { problem.textContent = text; problem.hidden = false; problem.scrollIntoView({ block: 'nearest' }); } };
        /** Runs a change, shows the new state in the dialog and refreshes the page behind it. */
        box.aemDo = async (call, done = '') => {
            box.querySelectorAll('.sigma-modal-footer button, .mantis-modal-body button').forEach(b => { b.disabled = true; });
            try { await call(); if (done) say(done); const data = await own(path); if (who !== person || !box.isConnected) return; fill(data); reload(); } catch (error) {
                box.querySelectorAll('button').forEach(b => { b.disabled = false; });
                complain(error.message);
            }
        };
        box.aemSay = complain;
        try { const data = await own(path); if (who === person && box.isConnected) fill(data); } catch (error) { box.querySelector('.mantis-modal-body').innerHTML = stateHtml('error', 'The record could not be loaded', error.message); }
        return box;
    }
    const observations = items => items.length ? table(['Observed', 'Source', 'Observation'], items.map(o => `<tr><td>${esc(formatDate(o.observed_at))}</td><td>${esc(words(o.source))}</td><td class="cm-wrap">${esc(o.summary)}${Object.keys(o.details || {}).length ? `<details><summary>Details</summary>${facts(Object.entries(o.details).filter(([, v]) => v !== null && v !== '').map(([k, v]) => [words(k), esc(v)]))}</details>` : ''}</td></tr>`), 'aem-small') : '<p class="hd-muted">No observation.</p>';
    const caseLinks = items => items.map(c => linkButton(`data-aem-case="${c.id}"`, c.name)).join(', ');

    /** Adds a reviewed record to a case as a reference. The server prepares the evidence and refuses what is not confirmed. */
    async function addToCase(path, title) {
        const evidence = await own(`${path}/case`);
        window.CaseTools.addToCase({
            title, items: [window.CaseTools.evidenceItem(evidence)], open: 'evidence', notice: 'The case gets a reference and a short copy without secrets. The record stays here.',
            async onDone(saved) { await own(`${path}/case`, 'POST', { case_id: saved.id, case_name: saved.name }).catch(error => say(error.message, 'error')); say(`Added to ${saved.name}.`); reload(); },
        });
    }

    async function visualize(assetId, b) {
        b.disabled = true;
        try {
            const d = await own(`/diagram?${query({ asset_id: assetId })}`);
            document.querySelector('.mantis-modal')?.mantisClose?.(true);
            if (d.shown < d.total) say(`The diagram shows the ${number(d.shown)} most important of ${number(d.total)} assets.`, 'info');
            await window.MantisStudio.openWithGeneratedDocument('diagram', d.title, { title: d.title, nodes: d.nodes, edges: d.edges });
        } catch (error) { say(error.message, 'error'); b.disabled = false; }
    }
    function searchIn(tab, value) {
        document.querySelector('.mantis-modal')?.mantisClose?.(true);
        document.querySelector(`.nav-item[data-tab="${tab}"]`)?.click();
        const box = $('ioc-input');
        if (box) { box.value = value; box.dispatchEvent(new Event('input', { bubbles: true })); box.focus(); }
    }

    async function openAsset(id) {
        const base = `/assets/${id}`, network = a => ['domain', 'ip', 'url', 'webapp'].includes(a.type);
        const context = async (box, a) => {
            const target = box.querySelector('[data-context]');
            try {
                const { items } = await own(`${base}/context`);
                if (!target.isConnected) return;
                target.innerHTML = facts(items.map(c => [c.label, c.state === 'unavailable' ? badge('critical', 'Unavailable') : c.items.length ? `${c.items.map(i => `<span class="aem-tech">${c.key === 'stealer' || c.key === 'exposure' ? esc(i.label) : linkButton(`data-aem-open="${esc(c.key)}" data-id="${esc(i.id)}"`, i.label)}${i.note ? ` ${muted(i.note)}` : ''}</span>`).join('')}${c.total > c.items.length ? muted(`${number(c.total)} in total`) : ''}` : c.total ? esc(c.text || number(c.total)) : muted(c.text || 'Nothing stored')]));
            } catch (error) { if (target?.isConnected) target.innerHTML = `<p class="hd-muted">${esc(error.message)}</p>`; }
        };
        const box = await detail(base, (a, frameBox) => ({
            title: a.value, tag: `${tone(OWNERSHIP, a.ownership)}${a.approval === 'approved' ? '' : badge(a.approval === 'pending' ? 'medium' : 'neutral', a.approval === 'pending' ? 'To review' : 'Excluded')}${a.shared_network ? badge('neutral', 'Shared network', 'Serves many unrelated customers') : ''}`,
            body: `<div class="hd-action-row aem-top">${network(a) ? `${button('Open in IOC Search', 'search', 'data-do="ioc"')}${button('Open in Infra Search', 'dns', 'data-do="infra"')}` : ''}${a.approval === 'excluded' ? '' : button('Visualize', 'schema', 'data-do="diagram"')}</div>
                ${facts([['Type', typeName(a.type)], ['Name', esc(a.name)], ['Origin', a.origin === 'asserted' ? 'Stated by the organization' : a.origin === 'inferred' ? `Inferred from ${esc(a.discovered_by)}` : `Observed by ${esc(a.discovered_by)}`], ['Relation to the profile', a.in_scope ? 'Inside its domains or networks' : 'The profile does not name its domain or network'], ['Observed', `${span(a.first_seen, a.last_seen)}${a.freshness === 'stale' ? ' (older than 30 days)' : ''}`], ['Assessment', `${esc(COVERAGE[a.coverage])}${a.assessed_at ? `, ${day(a.assessed_at)}` : ''}`], ['Related assets', a.related.map(r => `${linkButton(`data-aem-asset="${r.id}"`, r.name ? `${r.name} (${typeName(r.type).toLowerCase()})` : r.value)} ${muted(r.kind)}`).join(', ')]])}
                <form class="aem-form aem-inline">${field('Ownership', ownerships(a.ownership))}${field('Responsible person or team', input('owner', a.owner, 'maxlength="200"'))}${field('Criticality', levels(a.criticality))}${field('Exposure', exposures(a.exposure))}${field('Operating system', platforms(a.platform))}${field('Tags', input('tags', a.tags.join(', '), 'maxlength="400"'), 'Separated by commas')}${field('Notes', area('notes', a.notes, 'rows="2" maxlength="10000"'), '', true)}<div class="wide"><button type="submit" class="sigma-btn-secondary hd-small">${icon('save')} Save</button></div></form>
                ${section('Software', a.technologies.length ? table(['Technology', 'Source', 'Last seen', ''], a.technologies.map(t => `<tr class="${t.superseded ? 'aem-old' : ''}"><td>${technology(t)}</td><td>${esc(`${words(t.origin)}, ${t.source}`)}${t.superseded ? ' (not used)' : ''}</td><td>${day(t.last_seen)}</td><td><span class="sgm-row-actions">${t.conflict ? button('This is right', 'check', `data-do="resolve" data-id="${t.id}"`) : ''}${button('Remove', 'delete', `data-do="remove-tech" data-id="${t.id}"`)}</span></td></tr>`), 'aem-small') : '<p class="hd-muted">None recorded.</p>', a.technologies.some(t => t.conflict) ? 'Sources report different versions. Both stay in the history when you choose one.' : '', button('Add Software', 'add', 'data-do="add-tech"'))}
                ${a.services.length ? section('Services', table(['Port', 'Service', 'Product', 'Observed'], a.services.map(s => `<tr><td>${mono(`${s.port}/${s.protocol}`)}</td><td>${esc(s.name) || muted('Unknown')}</td><td>${esc(`${s.product} ${s.version}`.trim()) || muted('Unknown')}</td><td>${span(s.first_seen, s.last_seen)}${a.assessed_at && s.last_seen < a.assessed_at ? '<small>Not in the newest result</small>' : ''}</td></tr>`), 'aem-small')) : ''}
                ${section('Vulnerabilities', a.vulnerabilities.length ? a.vulnerabilities.slice(0, 10).map(v => row(`data-aem-cve="${v.id}"`, v.cve, `${v.product} ${v.version}`.trim(), tone(STATE, v.state))).join('') + (a.vulnerabilities.length > 10 ? `<p>${linkButton('data-do="all-cves"', `Show all ${number(a.vulnerabilities.length)}`)}</p>` : '') : `<p class="hd-muted">${a.technologies.length ? 'No CVE fits the recorded software.' : 'Without software, no CVE can be compared.'}</p>`)}
                ${section('Findings', a.findings.length ? a.findings.map(f => row(`data-aem-finding="${f.id}"`, f.title, words(f.severity), badge(STATUS[f.status], words(f.status)))).join('') : `<p class="hd-muted">${a.coverage === 'never' ? 'Unknown. No assessment covers this asset.' : 'None reported.'}</p>`)}
                ${a.assessments.length ? section('Assessments', a.assessments.map(i => row(`data-aem-import="${i.id}"`, i.name, i.tool, `<span class="hd-muted">${day(i.observed_at)}</span>`)).join('')) : ''}
                ${section('Known in MANTIS', `<div data-context><p class="hd-muted">Loading</p></div>`, 'Records of other modules that name this asset.')}
                ${section('Observations', observations(a.observations), 'They are never changed or overwritten.')}`,
            footer: `${button('Delete', 'delete', 'data-do="delete"')}${a.approval === 'excluded' ? '' : button('Exclude', 'block', 'data-do="excluded"')}${a.approval === 'approved' ? '' : button('Approve', 'check', 'data-do="approved"', 'primary')}`,
            then: () => context(frameBox, a),
        }));
        box.addEventListener('submit', event => { event.preventDefault(); const v = splitTags(values(event.target)); box.aemDo(() => own(base, 'PATCH', v), 'The asset was saved.'); });
        box.addEventListener('click', async event => {
            const b = event.target.closest('[data-do]');
            if (!b) return;
            const what = b.dataset.do, value = box.querySelector('h3').textContent;
            if (what === 'ioc' || what === 'infra') return searchIn(what === 'ioc' ? 'ioc-search' : 'infra', value);
            if (what === 'diagram') return visualize(id, b);
            if (what === 'all-cves') { box.mantisClose(true); return go('vulnerabilities', 'cves', { q: value }); }
            if (what === 'resolve') return box.aemDo(() => own(`${base}/resolve-conflict`, 'POST', { technology_id: Number(b.dataset.id) }));
            if (what === 'remove-tech') return box.aemDo(() => own(`/technologies/${b.dataset.id}`, 'DELETE'));
            if (what === 'add-tech') return addTech(id);
            if (what === 'approved') {
                const owner = box.querySelector('[name="ownership"]').value;
                return owner === 'unknown' ? box.aemSay('Choose under Ownership who owns this asset, then approve it.') : box.aemDo(() => own(`${base}/approval`, 'POST', { approval: what, ownership: owner }));
            }
            if (what === 'excluded') return box.aemDo(() => own(`${base}/approval`, 'POST', { approval: what }));
            if (!await window.mantisConfirm({ title: 'Delete asset', message: 'This removes the asset with its software, services, observations and findings. Exclude it instead to keep the history.', confirmText: 'Delete', danger: true })) return;
            try { await own(base, 'DELETE'); box.mantisClose(true); reload(); } catch (error) { say(error.message, 'error'); }
        });
    }

    const RESULTS = { new: ['New', 'Reported for the first time.'], reopened: ['Reopened', 'Closed earlier, and reported again.'], not_seen: ['Not seen again', 'Checked this time and not reported. Verify the fix before you close the finding.'], not_covered: ['Not covered', 'Known earlier. This assessment did not check them, or does not say so.'], known: ['Known', 'Reported before and still there.'] };
    async function openImport(id) {
        const base = `/imports/${id}`;
        let shown;
        const box = await detail(base, i => {
            shown = i;
            const c = i.coverage, p = i.previous, { problems = [], ...stats } = i.stats, done = i.status !== 'failed';
            const differs = p ? [['New assets', p.assets_added], ['Missing assets', p.assets_missing], ['Newly open ports', p.ports_opened], ['Ports no longer open', p.ports_gone]].filter(([, v]) => v.length) : [];
            return {
                title: i.name || i.filename, tag: done ? badge('valid', 'Imported') : badge('critical', 'Failed'),
                body: `${done ? '' : alertBox('error', 'error', `${esc(i.error)} Nothing was stored from this file.`)}${facts([[i.format in state.options.api_formats ? 'Read through' : 'File', mono(i.filename)], ['Source', esc([i.tool, formatName(i.format)].filter((x, n, all) => x && all.indexOf(x) === n).join(', '))], ['Asset', i.target ? mono(i.target) : ''], ['Assessed', i.finished_at ? `${i.started_at && i.started_at.slice(0, 10) !== i.finished_at.slice(0, 10) ? `${day(i.started_at)} to ` : ''}${day(i.finished_at)}` : done ? muted('The file does not say') : ''], ['Imported', `${esc(formatDate(i.imported_at))} by ${esc(i.imported_by)}`], ['File hash', i.format in state.options.api_formats ? '' : mono(i.sha256)]])}
                    ${done ? section('Coverage', `${facts([['Assets', c.assets === undefined ? '' : number(c.assets)], ['Ports', c.ports ? mono(c.ports) : ''], ['Checks with a result', c.checks ? number(c.checks) : ''], ['Tools', c.tools?.length ? esc(c.tools.join(', ')) : ''], ['Hosts that did not answer', c.hosts_down ? number(c.hosts_down) : ''], ['Results read', stats.results ? number(stats.results) : '']])}${c.limits?.length ? list(c.limits, '') : ''}`) : ''}
                    ${done ? section('Findings', Object.entries(RESULTS).filter(([k]) => i.counts[k]).map(([k, [label, text]]) => `<details class="aem-result" ${k === 'known' || k === 'not_covered' ? '' : 'open'}><summary>${esc(label)} (${number(i.counts[k])}) ${muted(text)}</summary>${i.findings[k].map(f => row(`data-aem-finding="${f.id}"`, f.title, [f.asset, f.port && `port ${f.port}`].filter(Boolean).join(', '), badge(LEVEL[f.severity], words(f.severity)))).join('')}${i.counts[k] > i.findings[k].length ? muted(`${number(i.findings[k].length)} of ${number(i.counts[k])} shown`) : ''}</details>`).join('') || `<p class="hd-muted">${i.format in state.options.api_formats ? 'The provider reported nothing that became a finding.' : 'This file reports no finding.'}</p>`) : ''}
                    ${p ? section('Compared with the one before', `${facts([['Earlier assessment', `${linkButton(`data-aem-import="${p.id}"`, p.name)} ${muted(`${formatDate((p.finished_at || p.imported_at).slice(0, 10))}, ${number(p.assets_both)} assets in both`)}`]])}${differs.length ? facts(differs.map(([k, v]) => [k, `${v.slice(0, 20).map(mono).join(', ')}${v.length > 20 ? ` ${muted(`and ${number(v.length - 20)} more`)}` : ''}`])) : '<p class="hd-muted">Same assets and ports.</p>'}`) : done && !['inventory', 'cyclonedx'].includes(i.format) ? section('Compared with the one before', '<p class="hd-muted">No earlier result of this tool covers the same assets.</p>') : ''}
                    ${i.assets.length ? section('Assets', `<div class="mantis-chips">${i.assets.slice(0, 60).map(a => linkButton(`data-aem-asset="${a.id}"`, a.value)).join('')}</div>${i.assets.length > 60 ? muted(`and ${number(i.assets.length - 60)} more`) : ''}`) : ''}
                    ${problems.length ? section('Rejected rows', list(problems, '')) : ''}`,
                footer: done ? button('Rename', 'edit', 'data-do="rename"') : button('Remove from List', 'delete', 'data-do="dismiss"'),
            };
        });
        box.addEventListener('click', async event => {
            const what = event.target.closest('[data-do]')?.dataset.do;
            if (what === 'rename') formModal({ title: 'Rename Assessment', save: 'Save', fields: field('Name', input('name', shown.name, 'required maxlength="200"'), '', true), async send(v) { await own(base, 'PATCH', v); reload(); setTimeout(() => openImport(id)); } });
            if (what === 'dismiss') try { await own(base, 'DELETE'); box.mantisClose(true); reload(); } catch (error) { box.aemSay(error.message); }
        });
    }

    async function openFinding(id) {
        let shown;
        const base = `/findings/${id}`, box = await detail(base, f => {
            shown = f;
            const s = f.signals, promote = ['confirmed', 'in_remediation', 'awaiting_verification', 'risk_accepted', 'resolved'].includes(f.status);
            const name = { confirmed: ['new', 'needs_validation'].includes(f.status) ? 'Confirm' : 'Back to Confirmed', dismissed: 'Dismiss', needs_validation: ['dismissed', 'resolved'].includes(f.status) ? 'Reopen' : 'Needs Validation', in_remediation: f.status === 'awaiting_verification' ? 'Fix Failed' : 'Start Fix', awaiting_verification: 'Fix Done', risk_accepted: 'Accept Risk', resolved: 'Resolve' };
            const next = { new: 'confirmed', needs_validation: 'confirmed', confirmed: 'in_remediation', in_remediation: 'awaiting_verification', awaiting_verification: 'resolved' }[f.status];
            return {
                title: f.title, tag: `${tone(TIER, s.tier)}${badge(STATUS[f.status], words(f.status))}${f.reopen_count ? badge('high', `Reopened ${f.reopen_count}×`) : ''}`,
                body: `${f.not_observed === 1 ? alertBox('warn', 'info', 'A later assessment checked this and did not report it. That does not prove a fix. Verify it, then resolve the finding.') : f.not_observed === 2 ? alertBox('', 'info', 'A later assessment does not name this finding, but it does not say whether it was checked. Its state is unknown.') : ''}${f.acceptance_expired ? alertBox('error', 'warning', `The accepted risk ended on ${day(f.accepted_until)}.`) : ''}
                    ${facts([['Why this priority', esc(words(s.why.join(', ')) || 'No signal raises it')], ['Asset', f.asset_id ? `${linkButton(`data-aem-asset="${f.asset_id}"`, f.asset)}${f.port ? ` ${muted(`port ${f.port}`)}` : ''}` : 'Whole organization'], ['Category', esc(state.options.categories[f.category])], ['CVE', f.cve ? linkButton(`data-aem-vuln="${esc(f.cve)}"`, f.cve) : ''], ['Applicability', f.cve ? tone(STATE, s.applicability) : ''], ['Threat', f.cve ? `<span class="aem-inline-threat">${threat(s)}</span>` : ''], ['Exposure and criticality', `${words(s.exposure)}, ${words(s.criticality).toLowerCase()} criticality`], ['Observed', `${span(f.first_seen, f.last_seen)}`], ['Accepted until', f.status === 'risk_accepted' ? day(f.accepted_until) : ''], ['Dismissed as', f.dismissal_reason ? words(f.dismissal_reason) : ''], ['Cases', caseLinks(f.cases)]])}
                    <form class="aem-form aem-inline">${field('Owner', input('owner', f.owner, 'maxlength="200"'))}${field('Due date', input('due_date', f.due_date, 'type="date"'))}${field('Severity', select('severity', state.options.severities, f.severity, 'Severity'))}${field('Recommended action', area('recommended_action', f.recommended_action, 'rows="2" maxlength="2000"'), '', true)}${field('Notes', area('notes', f.notes, 'rows="2" maxlength="10000"'), '', true)}<div class="wide"><button type="submit" class="sigma-btn-secondary hd-small">${icon('save')} Save</button></div></form>
                    ${f.leaks.length ? section('Leak records', f.leaks.map(i => row(`data-aem-item="${i.id}"`, i.title, state.options.sources[i.source], `<span class="hd-muted">${day(i.published_at)}</span>`)).join('')) : ''}
                    ${f.imports.length ? section('Assessments', table(['Assessed', 'Assessment', 'Result'], f.imports.map(i => `<tr><td>${day(i.finished_at || i.imported_at)}</td><td>${linkButton(`data-aem-import="${i.id}"`, i.name)}</td><td>${esc(RESULTS[i.result]?.[0] || words(i.result))}</td></tr>`), 'aem-small')) : ''}
                    ${section('Evidence', observations(f.observations), f.sources.length ? `Reported by ${f.sources.map(x => x.tool).filter((x, i, all) => all.indexOf(x) === i).join(', ')}.` : '')}
                    ${section('History', table(['Time', 'By', 'Change', 'Reason'], f.history.map(h => `<tr><td>${esc(formatDate(h.changed_at))}</td><td>${esc(h.username)}</td><td class="cm-wrap">${esc(`${words(h.field)}: ${h.old_value ? `from ${words(h.old_value)} to ` : ''}${words(h.new_value) || 'empty'}`)}</td><td class="cm-wrap">${esc(h.reason)}</td></tr>`), 'aem-small'))}`,
                footer: `${promote ? button('Add to Case', 'folder_managed', 'data-do="case"') : ''}${[...f.next].sort((a, b) => (a === next) - (b === next)).map(n => button(name[n], '', `data-to="${n}"`, n === next ? 'primary' : 'secondary')).join('')}`,
            };
        });
        const send = body => own(base, 'PATCH', { ...body, expected: shown.updated_at });
        box.addEventListener('submit', event => { event.preventDefault(); const v = values(event.target); box.aemDo(() => send(v), 'The finding was saved.'); });
        box.addEventListener('click', event => {
            if (event.target.closest('[data-do="case"]')) return addToCase(base, 'Add Finding to Case').catch(error => box.aemSay(error.message));
            const to = event.target.closest('[data-to]')?.dataset.to;
            if (!to) return;
            const ask = {
                dismissed: ['Dismiss Finding', `${field('Reason', select('dismissal_reason', [['false_positive', 'False positive'], ['not_applicable', 'Not applicable']], 'false_positive', 'Reason'), '', true)}${field('Note', area('reason'), '', true)}`],
                risk_accepted: ['Accept Risk', `${field('Accepted until', input('accepted_until', '', 'type="date" required'), '', true)}${field('Reason', area('reason', '', 'rows="3" required'), '', true)}`],
                awaiting_verification: ['Fix Done', field('What was fixed?', area('reason', '', 'rows="3" required'), 'The finding stays open until somebody verifies the fix.', true)],
                resolved: ['Resolve Finding', field('How was the fix verified?', area('reason', '', 'rows="3" required'), 'A missing result in a later assessment is not enough.', true)],
            }[to];
            if (!ask) return box.aemDo(() => send({ status: to }));
            formModal({ title: ask[0], fields: ask[1], save: ask[0], async send(v) { await send({ ...v, status: to }); reload(); setTimeout(() => openFinding(id)); } });
        });
    }

    async function openCve(id) {
        const base = `/applicability/${id}`, box = await detail(base, r => ({
            title: r.cve, tag: `${tone(STATE, r.state)}${r.override_state ? badge('neutral', 'Decided', `By ${r.override_by}`) : ''}${r.intel.kev ? badge('critical', 'KEV') : ''}`,
            body: `<div class="hd-action-row aem-top">${button('Open in Vulnerability Intel', 'open_in_new', `data-aem-vuln="${esc(r.cve)}"`)}${r.finding ? button('Open Finding', 'bug_report', `data-aem-finding="${r.finding.id}"`) : ''}</div>
                ${facts([['Vulnerability', esc(r.intel.title || '')], ['Summary', esc(r.intel.summary || '')], ['Asset', r.asset_id ? linkButton(`data-aem-asset="${r.asset_id}"`, r.asset) : 'Whole organization'], ['Product and version', r.product ? technology(r) : muted('Reported by a check, without a product')], ['Evaluated as', `${tone(STATE, r.evaluated_state)} ${esc(r.basis.join(' '))}`], ['Affected versions', r.versions_known ? 'Known on this computer' : 'Not known on this computer, so only the product was compared'], ['CVSS', r.intel.cvss ? esc(r.intel.cvss) : muted('Not known')], ['EPSS', r.intel.epss ? `${percent(r.intel.epss)} probability of exploitation in the next 30 days` : muted('Not known')], ['CISA KEV', r.intel.kev ? `Listed${r.intel.kev_added ? ` since ${day(r.intel.kev_added)}` : ''}` : 'Not listed'], ['Required by CISA', esc(r.intel.kev_action || '')], ['VEX state', mono(r.vex)], ['Product seen', r.last_seen ? span(r.first_seen, r.last_seen) : '']])}
                <form class="aem-form aem-inline">${field('Your decision', select('state', Object.keys(state.options.vex).map(s => [s, STATE[s][1]]), r.override_state, 'Decision', 'Use the evaluation'))}${field('Why it does not apply', select('justification', state.options.justifications, r.justification || 'code_not_present', 'Justification'), 'Only for Not applicable')}${field('Note', area('note', r.override_state ? r.override_note : '', 'rows="2" maxlength="2000"'), 'Needed for a decision. It ends when the version changes.', true)}<div class="wide"><button type="submit" class="sigma-btn-secondary hd-small">${icon('gavel')} Save Decision</button></div></form>
                ${section('Evidence', observations(r.observations))}`,
        }));
        box.addEventListener('submit', event => { event.preventDefault(); const v = values(event.target); box.aemDo(() => own(base, 'PATCH', v), 'The decision was saved.'); });
    }

    /** Where a record lives. The original stays in its own module. */
    const ORIGIN = {
        article: ['Open Article', i => window.ctiOpenArticle?.(i.ref)], kev: ['Open in Vulnerability Intel', i => window.openVulnIntelCve?.(i.ref)], ransomware: ['Open in Ransomware Intelligence', i => window.openRansomware?.(current().domains[0] || current().name)], ransomware_trend: ['Open in Ransomware Intelligence', () => window.openRansomware?.()],
        infrastructure: ['Open C2 and Tool Exposure', () => document.querySelector('.nav-item[data-tab="exposure-monitor"]')?.click()], package: ['Open Malicious Packages', () => document.querySelector('.nav-item[data-tab="osv-malicious"]')?.click()],
        stealer: ['Open in Stealer Intelligence', i => window.openStealerRecord?.(i.ref)], breach: ['Open Breach Watcher', () => document.querySelector('.nav-item[data-tab="breach-watcher"]')?.click()],
    };
    async function openItem(id) {
        let shown;
        const base = `/relevance/${id}`, box = await detail(base, i => {
            shown = i;
            const a = i.assessment, r = i.record, leak = LEAK_SOURCES.includes(i.source), gone = i.source === 'stealer' && r === null;
            return {
                title: i.title, tag: `${leak ? badge(i.tier === 1 ? 'high' : 'neutral', i.tier === 1 ? 'Direct match' : 'Possible') : badge(i.tier === 1 ? 'high' : 'neutral', `Tier ${i.tier}`)}${badge('neutral', state.options.sources[i.source])}${itemMarks(i)}`,
                body: `<div class="hd-action-row aem-top">${gone ? '' : button(ORIGIN[i.source][0], 'open_in_new', 'data-do="origin"')}${i.url ? link(i.url, 'Source') : ''}</div>${gone ? alertBox('warn', 'warning', 'The record was deleted in Stealer Intelligence. Only this reference is left.') : ''}
                    ${r ? section('Record', facts([['Site', mono(r.domain)], ['Account', mono(r.username || r.email || 'Not recorded')], ['Malware', esc(r.stealer_family) || muted('Not stated')], ['Log', esc(r.source_name)], ['Reported', `${span(r.first_seen, r.last_seen)}, in ${number(r.sightings || 1)} ${(r.sightings || 1) === 1 ? 'log' : 'logs'}`], ['Password', muted('Kept in Stealer Intelligence')]]), 'Read from Stealer Intelligence for this view and not stored here.') : ''}
                    <p class="hd-muted aem-note">Built from stored records by fixed rules, without AI.</p><div class="aem-answers">${[['What happened', a.what, ''], ['Why it matters here', a.why, ''], ['Who is concerned', a.who, ''], ['Technologies', a.technologies, 'None named.'], ['What is confirmed', a.confirmed, 'Nothing yet.'], ['What is unknown or unproven', a.unknown, 'Nothing open.'], ['What to do', a.actions, 'No action suggested.']].map(([t, v, none]) => `<div>${section(t, list(v, none))}</div>`).join('')}<div>${section('When', `<p>${day(a.when)}</p>`)}</div></div>
                    ${a.evidence.length ? section('Evidence', observations(a.evidence)) : ''}${i.cases.length ? facts([['Cases', caseLinks(i.cases)]]) : ''}${field('Note', area('note', i.note, 'rows="2" maxlength="2000" id="aem-item-note"'), i.reviewed_by ? `Decided by ${i.reviewed_by}, ${formatDate(i.reviewed_at)}` : 'Saved with your decision.')}`,
                footer: `${i.status === 'new' ? '' : button('Reopen', 'undo', 'data-set="new"')}${i.status === 'dismissed' ? '' : button('Dismiss', 'close', 'data-set="dismissed"')}${i.status === 'new' ? button('Confirm', 'check', 'data-set="confirmed"', i.finding_id || gone ? 'primary' : 'secondary') : ''}${i.status === 'new' || i.status === 'confirmed' ? button('Escalate', 'warning', 'data-set="escalated"') : ''}${['confirmed', 'escalated'].includes(i.status) ? button('Add to Case', 'folder_managed', 'data-do="case"') : ''}${i.finding_id ? button('Open Finding', 'bug_report', `data-aem-finding="${i.finding_id}"`) : gone ? '' : button('Create Finding', 'add', 'data-set="finding"', 'primary')}`,
            };
        });
        box.addEventListener('click', event => {
            const act = event.target.closest('[data-do]')?.dataset.do, to = event.target.closest('[data-set]')?.dataset.set;
            if (act === 'case') return addToCase(base, 'Add Record to Case').catch(error => box.aemSay(error.message));
            if (act === 'origin') { box.mantisClose(true); return ORIGIN[shown.source][1](shown); }
            if (!to) return;
            const note = box.querySelector('#aem-item-note').value;
            box.aemDo(() => to === 'finding' ? own(`${base}/create-finding`, 'POST', {}) : own(base, 'PATCH', { status: to, note }), to === 'finding' ? 'The finding was created.' : '');
        });
    }

    // ---- Longer work and files ----
    async function work(label, call, done) {
        if (state.busy) return;
        const who = person, org = state.org;
        state.busy = label;
        showProgress($('aem-progress'), { label });
        $('aem-progress').hidden = false;
        pane().querySelectorAll('[data-aem="refresh"], [data-aem="load-breaches"], [data-aem-nvd]').forEach(b => { b.disabled = true; });
        try { const result = await call(); if (who === person) done(result); } catch (error) { if (who === person) say(error.message, 'error'); } finally {
            if (who === person) {
                state.busy = '';
                try { state.orgs = (await api('/orgs')).items; } catch { /* the next load reports it */ }
                if (org === state.org && pane().style.display !== 'none') show();
            }
        }
    }
    const compared = r => {
        const a = r.applicability, broken = Object.values(r.sources).filter(s => s.state === 'unavailable').length;
        say(`${number(r.new)} new records, ${number(a.new_findings)} new findings.${a.ready ? '' : ' Vulnerability Intel is still being read, so CVEs were not compared.'}${broken ? ` ${number(broken)} ${broken === 1 ? 'source' : 'sources'} could not be read.` : ''}`, a.ready && !broken ? 'success' : 'warning');
    };
    const compare = () => own('/relevance/run', 'POST', {});
    const refresh = () => work('Comparing the inventory with the intelligence on this computer', compare, compared);

    async function download(path, name) {
        try {
            const res = await fetch(`${typeof API_BASE === 'string' ? API_BASE : ''}/api/aem/orgs/${state.org}${path}`);
            if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail || `The download failed (HTTP ${res.status}).`);
            const url = URL.createObjectURL(await res.blob());
            Object.assign(document.createElement('a'), { href: url, download: name }).click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        } catch (error) { say(error.message, 'error'); }
    }

    async function loadVersions(cve, b) {
        b.disabled = true;
        try {
            const saved = name => localStorage.getItem(`ioc_${name}_key`)?.trim() || '';
            const r = await getJson('/api/poc/enrich', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ cve, nvd_key: saved('nvd'), refresh: false }) });
            if (r.nvd?.error) throw new Error(r.nvd.error);
            if (!r.nvd?.data?.found) throw new Error(`NVD has no entry for ${cve}.`);
            work('Comparing the software with known vulnerabilities', () => own('/applicability/evaluate', 'POST', {}), e => say(e.ready ? `The versions of ${cve} were compared.` : 'Vulnerability Intel is still being read. Try again in a moment.', e.ready ? 'success' : 'warning'));
        } catch (error) { say(error.message, 'error'); b.disabled = false; }
    }

    const ACTIONS = {
        reload: open, clear: () => go(state.tab), refresh, import: importResults, profile: () => state.tab === 'profile' ? go('dashboard') : go('profile', 'details'), 'new-org': () => editOrg(null), 'edit-org': () => editOrg(current()), 'new-asset': addAsset, 'new-tech': () => addTech(), 'new-finding': addFinding,
        'export-assets': () => download('/assets/export.csv', 'assets.csv'), 'export-vex': () => download('/applicability/vex.json', 'vex.cdx.json'), 'load-catalog': loadCatalog, 'api-keys': () => window.openSettingsSection?.('api'),
        'load-breaches': () => work('Loading public breach reports', async () => { await getJson('/api/breach-watcher/stats?refresh=true'); return compare(); }, compared),
        async 'delete-org'() {
            const org = current();
            if (!await window.mantisConfirm({ title: 'Delete profile', message: `This removes "${org.name}" with all assets, findings, assessments and history. It cannot be undone. Cases keep their copies, marked as no longer having an original.`, confirmText: 'Delete', danger: true })) return;
            try { await api(`/orgs/${org.id}`, 'DELETE'); Object.assign(state, { org: 0, tab: 'dashboard', filters: {}, page: 0, tags: [] }); await open(); } catch (error) { say(error.message, 'error'); }
        },
    };
    async function quick(b, call) { b.disabled = true; try { await call(); reload(); } catch (error) { say(error.message, 'error'); b.disabled = false; } }

    const OPENERS = {
        cases: id => window.tiCases?.openCase(Number(id)), articles: id => window.ctiOpenArticle?.(id),
        infra: id => { document.querySelector('.nav-item[data-tab="infra"]')?.click(); window.InfraInvestigations?.restore(id); },
    };
    // The dialogs are outside the page, so links between records are handled for the whole document.
    document.addEventListener('click', event => {
        const at = event.target.closest?.('[data-aem-asset], [data-aem-finding], [data-aem-item], [data-aem-exposure], [data-aem-import], [data-aem-cve], [data-aem-case], [data-aem-vuln], [data-aem-open], [data-aem-group]');
        if (!at || !current()) return;
        const d = at.dataset, close = () => document.querySelector('.mantis-modal')?.mantisClose?.(true);
        if (d.aemAsset) openAsset(Number(d.aemAsset));
        else if (d.aemFinding) openFinding(Number(d.aemFinding));
        else if (d.aemItem) openItem(Number(d.aemItem));
        else if (d.aemExposure) openExposure(Number(d.aemExposure));
        else if (d.aemImport) openImport(Number(d.aemImport));
        else if (d.aemCve) openCve(Number(d.aemCve));
        else if (d.aemCase) { close(); window.tiCases?.openCase(Number(d.aemCase)); }
        else if (d.aemVuln) { close(); window.openVulnIntelCve?.(d.aemVuln); }
        else if (d.aemGroup) window.KnowledgeBase?.pivot('threat-actor', d.aemGroup);
        else if (d.aemOpen) { close(); OPENERS[d.aemOpen]?.(d.id); }
    });

    function bind(root) {
        if (root.dataset.bound) return;
        root.dataset.bound = '1';
        root.addEventListener('click', event => {
            const b = event.target.closest('button');
            if (!b || b.disabled) return;
            const d = b.dataset;
            if (d.aem) ACTIONS[d.aem]();
            else if (d.aemTab) go(d.aemTab);
            else if (d.aemSub) go(state.tab, d.aemSub);
            else if (d.aemGo) go(...JSON.parse(d.aemGo));
            else if (d.aemPage) { state.page = Number(d.aemPage); load().then(() => $('aem-sub')?.scrollIntoView({ block: 'nearest' })); }
            else if (d.bulk) decideRows(b);
            else if (d.aemDismiss) quick(b, () => own(`/relevance/${d.aemDismiss}`, 'PATCH', { status: 'dismissed' }));
            else if (d.aemRemoveTech) quick(b, async () => { for (const id of d.aemRemoveTech.split(',')) await own(`/technologies/${id}`, 'DELETE'); });
            else if (d.aemCheck) askProvider(d.aemCheck, b);
            else if (d.aemNvd) loadVersions(d.aemNvd, b);
        });
        root.addEventListener('change', event => {
            const t = event.target;
            if (t.id === 'aem-org') { Object.assign(state, { org: Number(t.value), tags: [], checked: [] }); return go(state.tab); }
            if (t.dataset.pickAll !== undefined) root.querySelectorAll('[data-pick]').forEach(b => { b.checked = t.checked; });
            if (t.closest('.aem-bulk, .aem-table')) return picked();
            if (t.closest('.aem-filters') && t.type !== 'search') filter();
        });
        root.addEventListener('input', event => { if (event.target.type === 'search') { clearTimeout(timer); timer = setTimeout(filter, 300); } });
        root.addEventListener('submit', event => { event.preventDefault(); filter(); });
    }
    function filter() { const form = pane().querySelector('.aem-filters'); if (form) { clearTimeout(timer); state.filters = values(form); state.page = 0; load(); } }

    window.openAem = () => { const root = pane(); if (!root) return; bind(root); open(); };
    /** Opens a profile, a view and its filters from another module. `then` runs when the page is there. */
    window.openAemView = target => { wanted = target; document.querySelector('.nav-item[data-tab="aem"]')?.click(); };
    /** Reopens a record that a case refers to, for example "aem:finding:3:12". */
    window.openAemRecord = reference => {
        const [, kind, org, id] = String(reference).split(':'), views = { finding: ['vulnerabilities', 'findings', openFinding], relevance: ['intel', 'reviewed', openItem], exposure: ['leaks', 'providers', openExposure], asset: ['assets', 'inventory', openAsset], cve: ['vulnerabilities', 'cves', openCve] }[kind];
        if (views) window.openAemView({ org: Number(org), tab: views[0], sub: views[1], then: () => views[2](Number(id)) });
    };
    // Nothing of the previous person stays on the page or in memory.
    document.addEventListener('mantis:user-changed', () => {
        turn += 1; person += 1; wanted = null;
        clearTimeout(timer);
        state = fresh();
        if (!pane()) return;
        if (document.querySelector('.mantis-modal .aem-problem')) document.querySelector('.mantis-modal').mantisClose(true);
        pane().innerHTML = '';
        if (pane().style.display !== 'none' && window.MantisAuth?.getUser?.()) window.openAem();
    });
})();

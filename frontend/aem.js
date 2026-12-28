// Asset & Exposure Management: seven tabs over one organization profile (backend/aem/).
(function () {
    const { escapeHtml: esc, icon, badge, formatDate, safeUrl, openModal, stateHtml, getJson, showProgress } = window.MantisUtils;
    const $ = id => document.getElementById(id);
    const number = n => Number(n || 0).toLocaleString();
    const words = text => { const t = String(text || '').replace(/_/g, ' '); return t.charAt(0).toUpperCase() + t.slice(1); };
    const TABS = { overview: ['Overview', 'grid_view'], organization: ['Organization', 'apartment'], assets: ['Asset Inventory', 'dns'], sources: ['Assessment & Sources', 'upload_file'], findings: ['Exposure Findings', 'bug_report'], relevance: ['Threat Relevance', 'radar'], actions: ['Actions', 'check_circle'] };
    const SUBTABS = {
        assets: { all: 'All Assets', pending: 'Pending Review', conflicts: 'Different Versions' }, sources: { import: 'Import Results', library: 'Assessment Library' }, findings: { findings: 'All Findings', applicability: 'Vulnerability Applicability' },
        relevance: { tier1: 'Tier 1: Alerts', tier2: 'Tier 2: To Review', reviewed: 'Reviewed' }, actions: { work: 'Remediation', activity: 'Activity Log' },
    };
    const PAGE = 50;
    const typeName = t => ({ ip: 'IP address', cidr: 'Network', url: 'URL', webapp: 'Web application', app: 'Application', repo: 'Repository', cloud: 'Cloud resource', asn: 'AS number' }[t] || words(t));
    const STATE = {
        confirmed_affected: ['critical', 'Confirmed affected'], version_match: ['high', 'Version match'], potentially_affected: ['medium', 'Potentially affected'], configuration_unknown: ['medium', 'Configuration unknown'], version_unknown: ['medium', 'Version unknown'],
        product_match: ['neutral', 'Product match'], insufficient_evidence: ['neutral', 'Insufficient evidence'], not_applicable: ['valid', 'Not applicable'], remediated: ['valid', 'Remediated'], observed: ['neutral', 'Observed'], 'not evaluated': ['neutral', 'Not evaluated'],
    };
    const TIER = { immediate: ['critical', 'Immediate'], high: ['high', 'High'], normal: ['neutral', 'Normal'], low: ['neutral', 'Low'] };
    const STATUS = { new: 'medium', needs_validation: 'medium', confirmed: 'high', in_remediation: 'low', risk_accepted: 'neutral', resolved: 'valid', dismissed: 'neutral' };
    const LEVEL = { critical: 'critical', high: 'high', medium: 'medium', low: 'low', info: 'neutral' };
    const fresh = () => ({ orgs: null, org: 0, tab: 'overview', sub: Object.fromEntries(Object.entries(SUBTABS).map(([t, s]) => [t, Object.keys(s)[0]])), filters: {}, page: 0, options: null, busy: '' });
    let state = fresh(), turn = 0, person = 0, timer = 0;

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
    const link = (url, text) => safeUrl(url) ? `<a class="tgm-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(text)} ${icon('open_in_new')}</a>` : esc(text);
    const linkButton = (attrs, text) => `<button type="button" class="ti-linkbtn" ${attrs}>${esc(text)}</button>`;
    const table = (columns, rows, cls = '') => `<div class="hd-table-wrap"><table class="hd-table aem-table ${cls}"><thead><tr>${columns.map(c => `<th scope="col">${c ? esc(c) : '<span class="aem-hidden">Actions</span>'}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
    const facts = rows => `<dl class="hd-meta-list">${rows.filter(r => r[1]).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`;
    const section = (title, body, note = '') => `<h4 class="mantis-section">${esc(title)}</h4>${note ? `<p class="hd-muted">${esc(note)}</p>` : ''}${body}`;
    const list = (items, none) => items.length ? `<ul class="aem-list">${items.map(i => `<li>${esc(i)}</li>`).join('')}</ul>` : `<p class="hd-muted">${esc(none)}</p>`;
    const panel = (title, body, action = '') => `<section class="sigma-panel ti-panel"><div class="ti-panel-head"><h4>${esc(title)}</h4>${action}</div>${body}</section>`;
    const select = (name, options, value, label, all = '') => `<select class="sigma-filter-select" name="${name}" aria-label="${esc(label)}">${all ? `<option value="">${esc(all)}</option>` : ''}${options.map(o => { const [v, t] = Array.isArray(o) ? o : [o, words(o) || 'Unknown']; return `<option value="${esc(v)}" ${v === (value ?? '') ? 'selected' : ''}>${esc(t)}</option>`; }).join('')}</select>`;
    const field = (label, control, hint = '', wide = false) => `<label class="aem-field ${wide ? 'wide' : ''}"><span>${esc(label)}</span>${control}${hint ? `<small>${esc(hint)}</small>` : ''}</label>`;
    const input = (name, value = '', attrs = '') => `<input class="hd-input" name="${name}" value="${esc(value)}" autocomplete="off" ${attrs}>`;
    const area = (name, value = '', attrs = 'rows="3"') => `<textarea class="hd-input" name="${name}" ${attrs}>${esc(value)}</textarea>`;
    const problemBox = '<p class="hd-alert error aem-problem" role="alert" hidden></p>';
    const technology = t => `<span class="aem-tech">${esc([t.vendor, t.product].filter(Boolean).join(' '))} ${t.version ? mono(t.version) : muted('version unknown')}${t.conflict ? badge('medium', 'differs', 'Sources report different versions') : ''}</span>`;
    const threat = intel => [intel?.kev && badge('critical', 'KEV', 'Listed in CISA KEV as exploited'), intel?.epss ? `<span title="Probability of exploitation in the next 30 days">EPSS ${(intel.epss * 100).toFixed(intel.epss < 0.1 ? 1 : 0)}%</span>` : '', (intel?.exploits || intel?.public_exploits) ? `<span title="Public research links in Vulnerability Intel">${number(intel.exploits || intel.public_exploits)} public</span>` : ''].filter(Boolean).join(' ') || muted('None known');

    function values(form) {
        const out = Object.fromEntries(new FormData(form));
        form.querySelectorAll('input[type="checkbox"]').forEach(box => { out[box.name] = box.checked; });
        return out;
    }

    /** A dialog with one form. `send` gets the values; a problem stays in the dialog, and the button waits for the answer. */
    function formModal({ title, fields, save, send, wide = false }) {
        const box = openModal({ title, body: `<form id="aem-form" class="aem-form">${fields}</form>${problemBox}`, footer: `<button type="button" class="sigma-btn-secondary" data-modal-close>Cancel</button><button type="submit" form="aem-form" class="sigma-btn-primary">${esc(save)}</button>` });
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
        const org = current();
        pane().innerHTML = `${window.MantisPageHeader.render({ tab: 'aem', title: 'Exposure Management', actionsHtml: `${state.orgs?.length ? `<select id="aem-org" class="sigma-filter-select" aria-label="Organization profile">${state.orgs.map(o => `<option value="${o.id}" ${o.id === state.org ? 'selected' : ''}>${esc(o.name)}${o.is_shared ? ' (shared)' : ''}</option>`).join('')}</select>` : ''}
                ${org ? `${button('Import Results', 'upload_file', 'data-aem="open-import"')}<button type="button" class="sigma-btn-primary hd-small" data-aem="correlate" title="Compares the inventory with the intelligence on this computer. No provider is asked.">${icon('sync')} Run Correlation</button>` : ''}` })}
            ${org ? `<div class="sigma-header-nav ti-nav"><div class="sigma-nav-tabs">${Object.entries(TABS).map(([id, [label, glyph]]) => `<button type="button" class="sigma-nav-tab ${id === state.tab ? 'active' : ''}" aria-pressed="${id === state.tab}" data-aem-tab="${id}">${icon(glyph)} <span>${esc(label)}</span></button>`).join('')}</div></div>` : ''}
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
            if (!current()) state.org = state.orgs[0]?.id || 0;
        } catch (error) {
            if (mine === turn) { frame(); $('aem-content').innerHTML = stateHtml('error', 'The profiles could not be loaded', error.message, button('Try again', 'refresh', 'data-aem="reload"')); }
            return;
        }
        show();
    }

    function show(tab = state.tab, sub = '') {
        if (tab !== state.tab || (sub && sub !== state.sub[tab])) { state.filters = {}; state.page = 0; }
        state.tab = tab;
        if (sub) state.sub[tab] = sub;
        frame();
        if (!current()) {
            $('aem-content').innerHTML = stateHtml('empty', 'No organization profile yet', 'A profile holds the assets, findings and relevant threats of one organization or lab. Only you and administrators can see it until you share it.', `<button type="button" class="sigma-btn-primary" data-aem="new-org">${icon('add')} New Profile</button>`);
            return;
        }
        const subs = SUBTABS[tab];
        $('aem-sub').innerHTML = `${subs ? `<div class="sigma-nav-tabs aem-subtabs">${Object.entries(subs).map(([id, label]) => `<button type="button" class="sigma-nav-tab ${id === state.sub[tab] ? 'active' : ''}" aria-pressed="${id === state.sub[tab]}" data-aem-sub="${id}">${esc(label)} <span class="aem-count" data-aem-count="${id}"></span></button>`).join('')}</div>` : ''}<div id="aem-toolbar"></div>`;
        $('aem-toolbar').innerHTML = toolbar();
        load();
    }

    const viewKey = () => SUBTABS[state.tab] ? `${state.tab}.${state.sub[state.tab]}` : state.tab;
    const search = label => `<input type="search" class="hd-input" name="q" placeholder="${esc(label)}" aria-label="${esc(label)}" value="${esc(state.filters.q || '')}">`;
    function toolbar() {
        const o = state.options, f = state.filters, line = (filters, actions = '') => `<form class="tgm-toolbar aem-filters">${filters}<span class="aem-actions">${actions}</span></form>`;
        const key = viewKey();
        if (state.tab === 'assets') return line(`${search('Search asset or technology')}${select('type', o.asset_types.map(t => [t, typeName(t)]), f.type, 'Type', 'All types')}${select('origin', o.origins, f.origin, 'Origin', 'All origins')}${select('exposure', o.exposures, f.exposure, 'Exposure', 'All exposures')}${select('criticality', o.levels, f.criticality, 'Criticality', 'All criticalities')}`,
            `${button('Export CSV', 'download', 'data-aem="export-assets"')}<button type="button" class="sigma-btn-primary hd-small" data-aem="new-asset">${icon('add')} Add Asset</button>`);
        if (key === 'findings.findings' || key === 'actions.work') return line(`${search('Search finding, asset or owner')}${select('status', [['open', 'Open'], ['all', 'All'], ...Object.keys(o.states)], f.status || 'open', 'Status')}${select('tier', Object.entries(TIER).map(([k, v]) => [k, v[1]]), f.tier, 'Priority', 'All priorities')}${select('category', Object.entries(o.categories), f.category, 'Category', 'All categories')}`,
            key === 'findings.findings' ? `<button type="button" class="sigma-btn-primary hd-small" data-aem="new-finding">${icon('add')} Add Finding</button>` : '');
        if (key === 'findings.applicability') return line(`${search('Search CVE, asset or product')}${select('state', Object.keys(o.vex).map(s => [s, STATE[s][1]]), f.state, 'State', 'All states')}<label class="hd-check"><input type="checkbox" name="kev" ${f.kev ? 'checked' : ''}> Exploited only (KEV)</label>`, `${button('Export VEX', 'download', 'data-aem="export-vex"')}${button('Evaluate', 'sync', 'data-aem="evaluate"')}`);
        if (key === 'sources.library') return line(`${search('Search check, CVE or category')}${select('source', [['nuclei', 'Nuclei templates'], ['nmap', 'Nmap scripts']], f.source, 'Source', 'All sources')}<label class="hd-check"><input type="checkbox" name="mine" ${f.mine ? 'checked' : ''}> Only CVEs that may concern this organization</label>`, isAdmin() ? button('Load index file', 'upload_file', 'data-aem="load-catalog"') : '');
        return state.tab === 'relevance' ? line(search('Search title or reason')) : '';
    }

    async function load() {
        const mine = ++turn, key = viewKey(), box = $('aem-content');
        box.classList.add('is-loading');
        if (!box.innerHTML) box.innerHTML = stateHtml('loading', 'Loading');
        try {
            const html = await VIEWS[key]();
            if (mine !== turn) return;
            box.innerHTML = html;
        } catch (error) {
            if (mine === turn) box.innerHTML = stateHtml('error', 'This view could not be loaded', error.message, button('Try again', 'refresh', 'data-aem="reload"'));
        } finally {
            if (mine === turn) box.classList.remove('is-loading');
        }
    }
    const reload = () => pane()?.style.display !== 'none' && current() && load();

    const paged = extra => query({ ...state.filters, ...extra, limit: PAGE, offset: state.page * PAGE });
    function pager(total) {
        if (total <= PAGE) return '';
        const last = Math.ceil(total / PAGE) - 1;
        return `<div class="sigma-pagination-bar tgm-pager"><span class="sigma-pagination-info">${number(state.page * PAGE + 1)}–${number(Math.min(total, (state.page + 1) * PAGE))} of ${number(total)}</span><div class="sigma-pagination-controls">${button('Previous', 'chevron_left', `data-aem-page="${state.page - 1}" ${state.page ? '' : 'disabled'}`)}${button('Next', 'chevron_right', `data-aem-page="${state.page + 1}" ${state.page < last ? '' : 'disabled'}`)}</div></div>`;
    }
    const counts = found => Object.entries(found).forEach(([k, n]) => { const el = document.querySelector(`#aem-sub [data-aem-count="${k}"]`); if (el) el.textContent = n ? number(n) : ''; });
    const filtered = () => Object.entries(state.filters).some(([k, v]) => v && !(k === 'status' && v === 'open'));
    const nothing = (title, text, action = '') => filtered() ? stateHtml('search', 'No match', 'Change or clear the filters.', button('Clear filters', 'close', 'data-aem="clear"')) : stateHtml('empty', title, text, action);

    const findingRows = items => items.map(f => `<tr><td class="aem-main">${linkButton(`data-aem-finding="${f.id}"`, f.title)}<small>${esc([f.cve && !f.title.includes(f.cve) ? f.cve : '', state.options.categories[f.category]].filter(Boolean).join(', '))}</small></td>
        <td>${f.asset_id ? linkButton(`data-aem-asset="${f.asset_id}"`, f.asset) : muted('Whole organization')}</td><td>${tone(TIER, f.signals.tier)}<small class="aem-why">${esc(f.signals.why.join(', '))}</small></td>
        <td>${badge(LEVEL[f.severity], words(f.severity))}</td><td>${f.cve ? tone(STATE, f.signals.applicability) : muted('Exposure')}</td><td class="aem-threat">${f.cve ? threat(f.signals) : muted('–')}</td>
        <td>${badge(STATUS[f.status], words(f.status))}${f.reopen_count ? badge('high', 'Reopened') : ''}${f.not_observed ? badge('neutral', 'Not seen again', 'The latest import does not report it. Check it before you close it.') : ''}${f.acceptance_expired ? badge('critical', 'Acceptance expired') : ''}</td>
        <td>${f.owner ? esc(f.owner) : muted('Nobody')}${f.due_date ? `<small class="${f.overdue ? 'aem-late' : ''}">Due ${day(f.due_date)}</small>` : ''}</td></tr>`);
    const FINDING_COLUMNS = ['Finding', 'Asset', 'Priority', 'Severity', 'Applicability', 'Threat activity', 'Status', 'Owner'];

    const VIEWS = {
        async overview() {
            const d = await own('/overview'), a = d.applicability, run = d.data.last_run || {}, top = Math.max(1, ...Object.values(a));
            const card = (label, value, note, tab, sub = '') => `<button type="button" class="sigma-stat-card" data-aem-go="${tab}" data-aem-go-sub="${sub}"><span class="info"><h4>${esc(label)}</h4><p class="number">${number(value)}</p><small>${esc(note)}</small></span></button>`;
            const problems = run.problems || [];
            return `<div class="sigma-stats-grid ti-kpis aem-kpis">${card('Assets', d.assets.all, `${number(d.assets.pending)} wait for review`, 'assets', d.assets.pending ? 'pending' : 'all')}${card('Affected CVEs', a.confirmed_affected + a.version_match, `Listed in CISA KEV: ${number(d.exploited)}`, 'findings', 'applicability')}
                ${card('Tier 1 alerts', d.relevance.tier1, `${number(d.relevance.tier2)} more to review`, 'relevance', 'tier1')}${card('Open findings', d.findings.open, `${number(d.findings.immediate)} immediate, ${number(d.findings.overdue)} overdue`, 'findings', 'findings')}</div>
                ${d.data.correlated_at ? '' : `<p class="hd-alert">${icon('info')} <span>Add assets with their software, then select Run Correlation.</span></p>`}${problems.length ? `<div class="hd-alert warn">${icon('warning')} <ul>${problems.map(p => `<li>${esc(p)}</li>`).join('')}</ul></div>` : ''}
                <div class="aem-columns">${panel('Most urgent findings', d.urgent.length ? d.urgent.map(f => `<button type="button" class="ti-row" data-aem-finding="${f.id}"><span class="ti-row-main"><strong>${esc(f.title)}</strong><small>${esc([f.asset || 'Whole organization', ...f.signals.why].join(', '))}</small></span><span class="ti-row-side">${tone(TIER, f.signals.tier)}</span></button>`).join('') : '<p class="hd-muted">No open finding.</p>')}
                ${panel('Evaluated CVEs by state', Object.values(a).some(Boolean) ? `<div class="aem-bars">${Object.entries(a).filter(([, n]) => n).map(([s, n]) => `<button type="button" class="aem-bar" data-aem-state="${s}"><span>${esc(STATE[s][1])}</span><i><b style="width:${Math.max(1, n / top * 100)}%"></b></i><em>${number(n)}</em></button>`).join('')}</div>` : '<p class="hd-muted">Nothing evaluated yet.</p>')}
                ${panel('Newest alerts', d.alerts.length ? d.alerts.map(i => `<button type="button" class="ti-row" data-aem-item="${i.id}"><span class="ti-row-main"><strong>${esc(i.title)}</strong><small>${esc(i.matches[0].text)}</small></span><span class="ti-row-side hd-muted">${day(i.published_at)}</span></button>`).join('') : '<p class="hd-muted">No open alert.</p>')}
                ${panel('Data used', facts([['Vulnerability data', d.data.vulnerabilities ? 'Loaded' : 'Not loaded'], ['Last correlation', d.data.correlated_at ? esc(formatDate(d.data.correlated_at)) : 'Never'], ['Articles read', run.articles === undefined ? '' : `${number(run.articles)} from ${number(run.days)} days${run.articles_skipped ? `, ${number(run.articles_skipped)} older ones skipped` : ''}`], ['Without version data', run.applicability?.without_ranges ? `CVEs: ${number(run.applicability.without_ranges)}. Load their versions in Vulnerability Applicability.` : ''], ['Provider requests', 'None']]))}</div>`;
        },
        async organization() {
            const o = current(), chips = items => items.length ? `<div class="mantis-chips">${items.map(i => `<span class="mantis-chip">${esc(i)}</span>`).join('')}</div>` : muted('None');
            const techs = (await own('/technologies')).items;
            return `<div class="aem-columns">${panel('Identity', facts([['Name', esc(o.name)], ['Other names', chips(o.aliases)], ['Sector', esc(o.sector) || muted('Not set')], ['Country', esc(o.country) || muted('Not set')], ['Other countries', chips(o.regions)], ['Interests', chips(o.interests)], ['Kind', o.is_lab ? 'Lab or fictional' : 'Organization'], ['Visible to', o.is_shared ? 'Everybody on this server' : 'Owner and administrators'], ['Owner', esc(o.owner_name)], ['Notes', o.notes ? `<span class="kb-text">${esc(o.notes)}</span>` : '']]),
                o.can_manage ? button('Edit', 'edit', 'data-aem="edit-org"') : '')}
                ${panel('Scope', `<p class="hd-muted">Marks which assets belong to the organization, and finds its domains in articles and claims.</p>${facts([['Domains', chips(o.domains)], ['Networks', chips(o.networks)]])}`)}
                ${panel('Technologies without an asset', `${techs.length ? table(['Technology', 'Package registry', 'Last stated', ''], techs.map(t => `<tr><td>${technology(t)}</td><td>${t.ecosystem ? esc(t.ecosystem) : muted('No package')}</td><td>${day(t.last_seen)}</td><td>${button('Remove', 'delete', `data-aem-remove-tech="${t.id}"`)}</td></tr>`), 'aem-small') : '<p class="hd-muted">Software and packages that the whole organization uses.</p>'}`, button('Add', 'add', 'data-aem="new-tech"'))}
                ${panel('Profiles', `<p class="hd-muted">Each profile is separate. Deleting one removes its assets, findings and history.</p><div class="hd-action-row">${button('New Profile', 'add', 'data-aem="new-org"')}${o.can_manage ? button('Delete This Profile', 'delete', 'data-aem="delete-org"') : ''}</div>`)}</div>`;
        },
        'assets.all': () => assetTable({}), 'assets.pending': () => assetTable({ approval: 'pending' }), 'assets.conflicts': () => assetTable({ conflicts: true }),
        async 'sources.import'() {
            const items = (await own('/imports')).items;
            return `<form id="aem-import" class="sigma-panel aem-form"><p class="wide hd-muted">Run your own authorized assessment, then add its result here. MANTIS never scans. Requests, responses and extracted secrets are not stored.</p>
                ${field('Format', select('format', Object.entries(state.options.formats), 'inventory', 'Format'))}${field('File, up to 25 MB', '<input type="file" class="hd-input" name="file" required>')}
                <div class="wide" id="aem-import-target" hidden>${field('Asset of the results', input('target', '', 'maxlength="500" placeholder="acme/web-portal"'), 'Needed when the results name files instead of addresses.')}</div>
                <p class="wide hd-muted" id="aem-import-hint">${esc(HINTS.inventory)}</p>${problemBox.replace('aem-problem', 'aem-problem wide')}<div class="wide"><button type="submit" class="sigma-btn-primary">${icon('upload_file')} Import</button></div></form>
                ${items.length ? table(['File', 'Format', 'Result', 'Imported', 'By'], items.map(i => `<tr><td>${mono(i.filename)}</td><td>${esc(state.options.formats[i.format])}</td><td class="cm-wrap">${importResult(i.stats)}</td><td>${esc(formatDate(i.imported_at))}</td><td>${esc(i.imported_by)}</td></tr>`)) : stateHtml('empty', 'No import yet', 'Start with an inventory file, so that later results can be compared with it.')}`;
        },
        async 'sources.library'() {
            const { mine, ...rest } = state.filters, d = await api(`/catalog?${query({ ...rest, org_id: mine ? state.org : '', limit: PAGE, offset: state.page * PAGE })}`);
            const known = Object.entries(d.sources).map(([k, s]) => `${k === 'nuclei' ? 'Nuclei templates (MIT license)' : 'Nmap scripts (documentation links only)'}: ${number(s.entries)} entries, loaded ${formatDate(s.imported_at)}`).join('. ');
            return `<p class="hd-muted aem-note">${esc(known ? `${known}. ` : '')}Descriptions of public checks. MANTIS neither stores nor runs them.</p>${d.items.length ? table(['Check', 'Source', 'Severity', 'Categories', 'Documentation'], d.items.map(c => `<tr><td class="aem-main"><strong>${esc(c.title || c.name)}</strong><small>${esc(c.name)}</small></td><td>${c.source === 'nuclei' ? 'Nuclei' : 'Nmap'}</td><td>${c.severity ? badge(LEVEL[c.severity] || 'neutral', words(c.severity)) : muted('Not stated')}</td>
                <td class="cm-wrap">${esc(c.categories.join(', '))}${c.careful.length ? ` ${badge('high', 'Can disturb systems', `Category: ${c.careful.join(', ')}`)}` : ''}</td><td>${link(c.url, 'Open')}</td></tr>`)) + pager(d.total) : nothing('The library is empty', isAdmin() ? 'Load cves.json from the nuclei-templates repository, or script.db from an installed Nmap.' : 'An administrator can load the index files.')}`;
        },
        async 'findings.findings'() {
            const d = await own(`/findings?${paged()}`);
            counts({ findings: d.counts.open });
            return d.items.length ? table(FINDING_COLUMNS, findingRows(d.items), 'aem-findings') + pager(d.total) : nothing('No finding', 'Findings come from imported results and from the comparison of your software with known vulnerabilities.', button('Import Results', 'upload_file', 'data-aem="open-import"'));
        },
        async 'findings.applicability'() {
            const d = await own(`/applicability?${paged()}`);
            counts({ applicability: Object.values(d.counts).reduce((a, b) => a + b, 0) });
            return `${d.ready ? '' : `<p class="hd-alert warn">${icon('warning')} <span>Vulnerability Intel is still being read or has no data. Severity and threat activity are missing.</span></p>`}${d.items.length ? table(['CVE', 'Asset', 'Technology', 'State', 'Reason', 'Threat activity', ''], d.items.map(r => `<tr><td class="aem-main">${mono(r.cve)}<small>${esc(r.intel.title || '')}</small></td>
                <td>${r.asset_id ? linkButton(`data-aem-asset="${r.asset_id}"`, r.asset) : muted('Whole organization')}</td><td>${r.product ? technology(r) : muted('Reported by a check')}</td><td>${tone(STATE, r.state)}${r.override_state ? badge('neutral', 'Decided', `By ${r.override_by}`) : ''}</td>
                <td class="cm-wrap aem-reason">${esc(r.override_note || r.basis.join(' '))}</td><td class="aem-threat">${threat(r.intel)}${r.check_available ? badge('neutral', 'Check exists', 'The Assessment Library has a check for this CVE') : ''}</td><td><span class="sgm-row-actions aem-stack">${r.versions_known ? '' : button('Load versions', 'download', `data-aem-nvd="${esc(r.cve)}" title="Asks NVD for the affected versions of this CVE. Nothing about the organization is sent."`)}${button('Decide', 'gavel', `data-aem-decide="${r.id}"`)}</span></td></tr>`), 'aem-wide') + pager(d.total) : nothing('Nothing evaluated yet', 'Add technologies with vendor, product and version, then evaluate them.')}`;
        },
        'relevance.tier1': () => relevanceTable('tier1'), 'relevance.tier2': () => relevanceTable('tier2'), 'relevance.reviewed': () => relevanceTable('reviewed'),
        async 'actions.work'() {
            const d = await own(`/findings?${paged({ assigned: true })}`);
            counts({ work: d.total });
            return `<p class="hd-muted aem-note">Findings with an owner, a due date, a running fix or an accepted risk.</p>${d.items.length ? table(FINDING_COLUMNS, findingRows(d.items), 'aem-findings') + pager(d.total) : nothing('No planned work', 'Open a finding to give it an owner and a due date.')}`;
        },
        async 'actions.activity'() {
            const d = await own(`/audit?${query({ limit: PAGE, offset: state.page * PAGE })}`);
            const detail = e => Object.entries(e.details).filter(([, v]) => v !== '' && v !== null && !(Array.isArray(v) && !v.length)).map(([k, v]) => `${words(k)}: ${Array.isArray(v) ? v.join(', ') : words(v)}`).join('. ');
            return table(['Time', 'Person', 'Action', 'Details'], d.items.map(e => `<tr><td>${esc(formatDate(e.created_at))}</td><td>${esc(e.username)}</td><td>${esc(`${words(e.action)} ${e.entity}${e.entity_id ? ` ${e.entity_id}` : ''}`)}</td><td class="cm-wrap">${esc(detail(e))}</td></tr>`)) + pager(d.total);
        },
    };

    const HINTS = {
        inventory: 'Columns: type, value, name, criticality, exposure, platform, owner, vendor, product, version, cpe, ecosystem. Only value is needed. The rows count as stated by the organization.',
        nuclei: 'Create it with nuclei -jsonl. New addresses wait for review.', nmap: 'Create it with nmap -oX, with -sV for versions. New addresses wait for review.', sarif: 'Result format of many scanners, such as Trivy, Semgrep or ZAP.',
    };
    const importResult = stats => {
        const { problems = [], ...rest } = stats;
        return `${esc(Object.entries(rest).filter(([, n]) => n).map(([k, n]) => `${words(k)}: ${number(n)}`).join(', ') || 'Nothing new')}${problems.length ? `<details><summary>Rejected rows</summary>${list(problems, '')}</details>` : ''}`;
    };

    async function assetTable(extra) {
        const d = await own(`/assets?${paged(extra)}`), o = state.sub.assets;
        counts(d.counts);
        if (!d.items.length) return nothing(...({ pending: ['Nothing to review', 'Assets that an import finds for the first time appear here.'], conflicts: ['All sources agree', 'Assets appear here when two sources report different versions of the same product.'] }[o] || ['No asset yet', 'Add assets by hand or import an inventory file.', button('Import Results', 'upload_file', 'data-aem="open-import"')]));
        return table(['Asset', 'Origin', 'Exposure', 'Criticality', 'Software', 'Findings', 'Last seen', ''], d.items.map(a => `<tr><td class="aem-main">${linkButton(`data-aem-asset="${a.id}"`, a.value)}<small>${esc([a.name, typeName(a.type)].filter(Boolean).join(', '))}</small></td>
            <td>${badge(a.origin === 'asserted' ? 'valid' : 'neutral', words(a.origin), a.origin === 'asserted' ? 'Stated by the organization' : `Found by ${a.discovered_by}`)}${a.approval === 'approved' ? '' : badge(a.approval === 'pending' ? 'medium' : 'neutral', words(a.approval))}${a.shared_network ? badge('neutral', 'Shared network', 'Serves many unrelated customers') : ''}</td>
            <td>${words(a.exposure)}${a.in_scope || ['app', 'repo', 'cloud', 'asn'].includes(a.type) ? '' : `<small>Outside the scope</small>`}</td><td>${badge(LEVEL[a.criticality], words(a.criticality))}</td><td class="cm-wrap">${a.technologies.slice(0, 4).map(technology).join('') || muted('None')}${a.technologies.length > 4 ? muted(`and ${a.technologies.length - 4} more`) : ''}</td>
            <td class="hd-num">${number(a.open_findings)}</td><td>${day(a.last_seen)}${a.freshness === 'stale' ? '<small>Older than 30 days</small>' : ''}</td>
            <td><span class="sgm-row-actions">${a.approval === 'pending' ? `${button('Approve', 'check', `data-aem-approve="${a.id}"`)}${button('Exclude', 'block', `data-aem-exclude="${a.id}"`)}` : ''}</span></td></tr>`), 'aem-wide') + pager(d.total);
    }

    async function relevanceTable(view) {
        const d = await own(`/relevance?${paged({ view })}`);
        counts(d.counts);
        const empty = { tier1: ['No open alert', 'Alerts are exact matches: a CVE of your software, your domain or name, or a malicious package you use.'], tier2: ['Nothing to review', 'Broad matches, such as your sector and country, appear here.'], reviewed: ['Nothing reviewed yet', 'Items you decided on appear here.'] }[view];
        return d.items.length ? table(['Title', 'Source', 'Why it matters here', 'Date', view === 'reviewed' ? 'Decision' : ''], d.items.map(i => `<tr><td class="aem-main">${linkButton(`data-aem-item="${i.id}"`, i.title)}${i.changed ? badge('medium', 'Stronger match', 'You decided earlier. Since then a stronger match was found.') : ''}</td><td>${esc(state.options.sources[i.source])}</td>
            <td class="cm-wrap">${esc(i.matches[0].text)}${i.matches.length > 1 ? `<small>and ${number(i.matches.length - 1)} more reasons</small>` : ''}</td><td>${day(i.published_at)}</td><td>${view === 'reviewed' ? `${badge(i.status === 'dismissed' ? 'neutral' : 'valid', words(i.status))}<small>${esc(i.reviewed_by)}</small>` : `<span class="sgm-row-actions">${button('Dismiss', 'close', `data-aem-dismiss="${i.id}"`)}</span>`}</td></tr>`), 'aem-relevance') + pager(d.total) : nothing(...empty);
    }

    // ---- Dialogs ----
    function editOrg(org) {
        const o = org || { aliases: [], regions: [], domains: [], networks: [], interests: [] }, lines = (name, label, hint) => field(label, area(name, o[name].join('\n'), 'rows="3" spellcheck="false"'), hint);
        formModal({
            title: org ? 'Edit Profile' : 'New Profile', save: org ? 'Save' : 'Create', wide: true,
            fields: `${field('Name', input('name', o.name || '', 'required minlength="2" maxlength="200"'))}${field('Sector', input('sector', o.sector || '', 'list="aem-sectors" maxlength="120"') + `<datalist id="aem-sectors">${state.options.sectors.map(s => `<option value="${esc(words(s))}">`).join('')}</datalist>`)}
                ${field('Country', input('country', o.country || '', 'maxlength="120"'))}${lines('regions', 'Other countries', 'One in each line')}${lines('aliases', 'Other names', 'One in each line. Used to find the organization in articles.')}${lines('interests', 'Interests', 'One in each line, such as edge appliances')}
                ${lines('domains', 'Domains', 'One in each line, such as example.com. Subdomains are included.')}${lines('networks', 'Networks', 'One in each line, such as 203.0.113.0/28')}${field('Notes', area('notes', o.notes || ''), '', true)}
                <label class="hd-check"><input type="checkbox" name="is_lab" ${o.is_lab ? 'checked' : ''}> Lab or fictional organization</label><label class="hd-check"><input type="checkbox" name="is_shared" ${o.is_shared ? 'checked' : ''}> Share with everybody on this server, who can then also change assets and findings</label>`,
            async send(v) {
                for (const name of ['aliases', 'regions', 'domains', 'networks', 'interests']) v[name] = v[name].split('\n').map(s => s.trim()).filter(Boolean);
                const saved = await api(org ? `/orgs/${org.id}` : '/orgs', org ? 'PUT' : 'POST', { ...v, expected: org?.updated_at });
                if (!org) Object.assign(state, { org: saved.id, tab: 'organization', filters: {}, page: 0 });
                await open();
            },
        });
    }

    const techFields = `${field('Vendor', input('vendor', '', 'maxlength="200" placeholder="Palo Alto Networks"'))}${field('Product', input('product', '', 'maxlength="200" placeholder="PAN-OS"'))}${field('Version', input('version', '', 'maxlength="80"'), 'As the product shows it, with the build of a Linux distribution')}${field('CPE name', input('cpe', '', 'maxlength="300"'), 'Optional')}`;
    const levels = value => select('criticality', state.options.levels, value, 'Criticality'), exposures = value => select('exposure', state.options.exposures, value, 'Exposure');
    const platforms = value => select('platform', state.options.platforms.map(p => [p, p === 'macos' ? 'macOS' : words(p) || 'Unknown']), value, 'Platform');
    const addAsset = () => formModal({
        title: 'Add Asset', save: 'Add', wide: true,
        fields: `${field('Address or name', input('value', '', 'required maxlength="500" placeholder="vpn.example.com"'), 'A domain, IP address, network, URL, repository or application')}${field('Type', select('type', state.options.asset_types, '', 'Type', 'Recognize automatically'))}${field('Criticality', levels('medium'))}${field('Exposure', exposures('unknown'))}${field('Operating system', platforms(''))}${field('Owner', input('owner', '', 'maxlength="200"'))}<h4 class="mantis-section wide">Software, optional</h4>${techFields}`,
        async send(v) { const made = await own('/assets', 'POST', v); say(made.new ? 'The asset was added.' : 'The asset was already known and has been updated.'); reload(); },
    });
    const addTech = (assetId = null) => formModal({
        title: 'Add Technology', save: 'Add', fields: `${techFields}${field('Package registry', input('ecosystem', '', 'maxlength="40" placeholder="npm"'), 'Only for packages, such as npm or PyPI. They are compared with known malicious packages.')}`,
        async send(v) { await own('/technologies', 'POST', { ...v, asset_id: assetId }); reload(); },
    });
    const addFinding = () => formModal({
        title: 'Add Finding', save: 'Add', fields: `${field('Title', input('title', '', 'required minlength="3" maxlength="300"'), '', true)}${field('Category', select('category', Object.entries(state.options.categories), 'configuration_weakness', 'Category'))}${field('Severity', select('severity', state.options.severities, 'medium', 'Severity'))}${field('CVE', input('cve', '', 'maxlength="20"'), 'Optional')}${field('Asset number', input('asset_id', '', 'type="number" min="1"'), 'Optional. The number is in the details of the asset.')}${field('Recommended action', area('recommended_action'), '', true)}`,
        async send(v) { await own('/findings', 'POST', { ...v, asset_id: v.asset_id ? Number(v.asset_id) : null }); reload(); },
    });

    async function detail(path, build, wide = true) {
        const who = person, box = openModal({ title: 'Loading', body: stateHtml('loading', 'Loading') });
        if (wide) box.classList.add('mantis-modal-wide');
        const fill = data => {
            const { title, tag = '', body, footer = '' } = build(data, box);
            box.querySelector('h3').textContent = title;
            box.querySelector('[role="dialog"]').setAttribute('aria-label', title);
            box.querySelector('.mantis-modal-tag')?.remove();
            if (tag) box.querySelector('h3').insertAdjacentHTML('afterend', `<span class="mantis-modal-tag mantis-chips">${tag}</span>`);
            box.querySelector('.mantis-modal-body').innerHTML = `${problemBox}${body}`;
            box.querySelector('.sigma-modal-footer')?.remove();
            if (footer) box.querySelector('.mantis-modal-box').insertAdjacentHTML('beforeend', `<div class="sigma-modal-footer">${footer}</div>`);
        };
        /** Runs a change, shows the new state in the dialog and refreshes the page behind it. */
        box.aemDo = async (call, done = '') => {
            box.querySelectorAll('.sigma-modal-footer button, .mantis-modal-body button').forEach(b => { b.disabled = true; });
            try { await call(); if (done) say(done); const data = await own(path); if (who !== person || !box.isConnected) return; fill(data); reload(); } catch (error) {
                const problem = box.querySelector('.aem-problem');
                box.querySelectorAll('button').forEach(b => { b.disabled = false; });
                if (problem) { problem.textContent = error.message; problem.hidden = false; problem.scrollIntoView({ block: 'nearest' }); }
            }
        };
        try { const data = await own(path); if (who === person && box.isConnected) fill(data); } catch (error) { box.querySelector('.mantis-modal-body').innerHTML = stateHtml('error', 'The record could not be loaded', error.message); }
        return box;
    }
    const observations = items => items.length ? table(['Observed', 'Source', 'Observation'], items.map(o => `<tr><td>${esc(formatDate(o.observed_at))}</td><td>${esc(o.source)}</td><td class="cm-wrap">${esc(o.summary)}${Object.keys(o.details).length ? `<details><summary>Details</summary><pre class="kb-raw">${esc(Object.entries(o.details).filter(([, v]) => v !== null && v !== '').map(([k, v]) => `${words(k)}: ${v}`).join('\n'))}</pre></details>` : ''}</td></tr>`), 'aem-small') : '<p class="hd-muted">No observation.</p>';

    async function openAsset(id) {
        const box = await detail(`/assets/${id}`, a => ({
            title: a.value, tag: `${badge(a.origin === 'asserted' ? 'valid' : 'neutral', words(a.origin))}${badge(a.approval === 'pending' ? 'medium' : 'neutral', words(a.approval))}${a.shared_network ? badge('neutral', 'Shared network') : ''}`,
            body: `${facts([['Number', String(a.id)], ['Type', typeName(a.type)], ['Found by', esc(a.discovered_by)], ['In scope', a.in_scope ? 'Yes' : 'No, the profile does not name its domain or network'], ['First seen', day(a.first_seen)], ['Last seen', `${day(a.last_seen)} (${a.freshness})`], ['Related', a.related.map(r => `${linkButton(`data-aem-asset="${r.id}"`, r.value)} ${muted(r.kind)}`).join(', ')]])}
                <form class="aem-form aem-inline" data-aem-form="asset">${field('Criticality', levels(a.criticality))}${field('Exposure', exposures(a.exposure))}${field('Operating system', platforms(a.platform))}${field('Owner', input('owner', a.owner, 'maxlength="200"'))}<div class="wide"><button type="submit" class="sigma-btn-secondary hd-small">${icon('save')} Save</button></div></form>
                ${section('Software', a.technologies.length ? table(['Technology', 'Source', 'Last seen', ''], a.technologies.map(t => `<tr class="${t.superseded ? 'aem-old' : ''}"><td>${technology(t)}</td><td>${esc(`${words(t.origin)}, ${t.source}`)}${t.superseded ? ' (not used)' : ''}</td><td>${day(t.last_seen)}</td><td><span class="sgm-row-actions">${t.conflict ? button('This is right', 'check', `data-do="resolve" data-id="${t.id}"`) : ''}${button('Remove', 'delete', `data-do="remove-tech" data-id="${t.id}"`)}</span></td></tr>`), 'aem-small') : '<p class="hd-muted">None.</p>', a.technologies.some(t => t.conflict) ? 'Sources report different versions. Both stay in the history when you choose one.' : '')}
                ${a.services.length ? section('Services', table(['Port', 'Service', 'Product', 'Last seen'], a.services.map(s => `<tr><td>${mono(`${s.port}/${s.protocol}`)}</td><td>${esc(s.name) || muted('Unknown')}</td><td>${esc(`${s.product} ${s.version}`.trim()) || muted('Unknown')}</td><td>${day(s.last_seen)}</td></tr>`), 'aem-small')) : ''}
                ${a.findings.length ? section('Findings', a.findings.map(f => `<button type="button" class="ti-row" data-aem-finding="${f.id}"><span class="ti-row-main"><strong>${esc(f.title)}</strong></span><span class="ti-row-side">${badge(STATUS[f.status], words(f.status))}</span></button>`).join('')) : ''}
                ${section('Observations', observations(a.observations), 'They are never changed or overwritten.')}`,
            footer: `${button('Delete', 'delete', 'data-do="delete"')}${button('Add technology', 'add', 'data-do="add-tech"')}${a.approval === 'approved' ? button('Exclude', 'block', 'data-do="excluded"') : button('Approve', 'check', 'data-do="approved"', 'primary')}${a.approval === 'pending' ? button('Exclude', 'block', 'data-do="excluded"') : ''}`,
        }));
        const base = `/assets/${id}`;
        box.addEventListener('submit', event => { event.preventDefault(); const v = values(event.target); box.aemDo(() => own(base, 'PATCH', v), 'The asset was saved.'); });
        box.addEventListener('click', async event => {
            const b = event.target.closest('[data-do]');
            if (!b) return;
            const what = b.dataset.do;
            if (what === 'resolve') return box.aemDo(() => own(`${base}/resolve-conflict`, 'POST', { technology_id: Number(b.dataset.id) }));
            if (what === 'remove-tech') return box.aemDo(() => own(`/technologies/${b.dataset.id}`, 'DELETE'));
            if (what === 'add-tech') return addTech(id);
            if (what !== 'delete') return box.aemDo(() => own(`${base}/approval`, 'POST', { approval: what }));
            if (!await window.mantisConfirm({ title: 'Delete asset', message: 'This removes the asset with its software, services, observations and findings.', confirmText: 'Delete', danger: true })) return;
            try { await own(base, 'DELETE'); box.mantisClose(true); reload(); } catch (error) { say(error.message, 'error'); }
        });
    }

    async function openFinding(id) {
        let shown;
        const box = await detail(`/findings/${id}`, f => {
            shown = f;
            const s = f.signals;
            return {
                title: f.title, tag: `${tone(TIER, s.tier)}${badge(STATUS[f.status], words(f.status))}${f.reopen_count ? badge('high', `Reopened ${f.reopen_count}×`) : ''}`,
                body: `${f.not_observed ? `<p class="hd-alert warn">${icon('info')} <span>The latest import does not report this any more. That does not prove a fix. Check it, then close the finding.</span></p>` : ''}${f.acceptance_expired ? `<p class="hd-alert error">${icon('warning')} <span>The accepted risk ended on ${day(f.accepted_until)}.</span></p>` : ''}
                    ${facts([['Why this priority', esc(words(s.why.join(', ')) || 'No signal raises it')], ['Asset', f.asset_id ? linkButton(`data-aem-asset="${f.asset_id}"`, f.asset) : 'Whole organization'], ['Category', esc(state.options.categories[f.category])], ['CVE', f.cve ? link(`https://nvd.nist.gov/vuln/detail/${f.cve}`, f.cve) : '']])}
                    ${section('Five signals', table(['Applicability', 'Exposure', 'Threat activity', 'Criticality', 'Evidence'], [`<tr><td>${tone(STATE, s.applicability)}</td><td>${words(s.exposure)}</td><td>${f.cve ? threat(s) : muted('Not a CVE')}</td><td>${words(s.criticality)}</td><td>${words(s.freshness)}, ${day(f.last_seen)}</td></tr>`], 'aem-small'))}
                    <form class="aem-form aem-inline" data-aem-form="finding">${field('Owner', input('owner', f.owner, 'maxlength="200"'))}${field('Due date', input('due_date', f.due_date, 'type="date"'))}${field('Severity', select('severity', state.options.severities, f.severity, 'Severity'))}${field('Recommended action', area('recommended_action', f.recommended_action, 'rows="2" maxlength="2000"'), '', true)}${field('Notes', area('notes', f.notes, 'rows="2" maxlength="10000"'), '', true)}<div class="wide"><button type="submit" class="sigma-btn-secondary hd-small">${icon('save')} Save</button></div></form>
                    ${section('Evidence', observations(f.observations), `Reported by ${f.sources.map(x => x.tool).filter((x, i, all) => all.indexOf(x) === i).join(', ')}.`)}
                    ${section('History', table(['Time', 'By', 'Change', 'Reason'], f.history.map(h => `<tr><td>${esc(formatDate(h.changed_at))}</td><td>${esc(h.username)}</td><td class="cm-wrap">${esc(`${words(h.field)}: ${h.old_value ? `from ${words(h.old_value)} to ` : ''}${words(h.new_value) || 'empty'}`)}</td><td class="cm-wrap">${esc(h.reason)}</td></tr>`), 'aem-small'))}`,
                footer: f.next.map(n => button({ confirmed: 'Confirm', dismissed: 'Dismiss', needs_validation: ['dismissed', 'resolved'].includes(f.status) ? 'Reopen' : 'Needs validation', in_remediation: 'Start fix', risk_accepted: 'Accept risk', resolved: 'Resolve' }[n], '', `data-to="${n}"`)).join(''),
            };
        });
        const send = body => own(`/findings/${id}`, 'PATCH', { ...body, expected: shown.updated_at });
        box.addEventListener('submit', event => { event.preventDefault(); const v = values(event.target); box.aemDo(() => send(v), 'The finding was saved.'); });
        box.addEventListener('click', event => {
            const to = event.target.closest('[data-to]')?.dataset.to;
            if (!to) return;
            const ask = {
                dismissed: ['Dismiss Finding', `${field('Reason', select('dismissal_reason', [['false_positive', 'False positive'], ['not_applicable', 'Not applicable']], 'false_positive', 'Reason'), '', true)}${field('Note', area('reason'), '', true)}`],
                risk_accepted: ['Accept Risk', `${field('Accepted until', input('accepted_until', '', 'type="date" required'), '', true)}${field('Reason', area('reason', '', 'rows="3" required'), '', true)}`],
                resolved: ['Resolve Finding', field('How was the fix verified?', area('reason', '', 'rows="3" required'), '', true)],
            }[to];
            if (!ask) return box.aemDo(() => send({ status: to }));
            formModal({ title: ask[0], fields: ask[1], save: ask[0], async send(v) { await send({ ...v, status: to }); reload(); setTimeout(() => openFinding(id)); } });
        });
    }

    function decideCve(row) {
        formModal({
            title: `${row.cve} on ${row.asset || 'the organization'}`, save: 'Save decision',
            fields: `<div class="wide">${facts([['Evaluated as', tone(STATE, row.evaluated_state)], ['Reason', esc(row.basis.join(' '))], ['Technology', row.product ? technology(row) : ''], ['VEX', mono(row.vex)], ['Summary', esc(row.intel.summary || '')]])}</div>${field('Your decision', select('state', Object.keys(state.options.vex).map(s => [s, STATE[s][1]]), row.override_state, 'Decision', 'Use the evaluation'))}
                ${field('Why it does not apply', select('justification', state.options.justifications, row.justification || 'code_not_present', 'Justification'), 'Only for Not applicable')}${field('Note', area('note', row.override_state ? row.override_note : ''), 'Needed for a decision. It ends when the version changes.', true)}`,
            async send(v) { await own(`/applicability/${row.id}`, 'PATCH', v); reload(); },
        });
    }

    async function openItem(id) {
        const box = await detail(`/relevance/${id}`, i => {
            const a = i.assessment;
            return {
                title: i.title, tag: `${badge(i.tier === 1 ? 'high' : 'neutral', `Tier ${i.tier}`)}${badge('neutral', state.options.sources[i.source])}${i.status === 'new' ? '' : badge('valid', words(i.status))}`,
                body: `<p class="hd-muted">Built from stored records, without AI. ${i.url ? link(i.url, 'Open the source') : ''}</p><div class="aem-answers">${[['What happened', a.what, ''], ['Who is concerned', a.who, ''], ['Technologies', a.technologies, 'None named.'], ['Why it matters here', a.why, ''], ['What is confirmed', a.confirmed, 'Nothing yet.'], ['What is unknown or unproven', a.unknown, 'Nothing open.'], ['What to do', a.actions, 'No action suggested.']].map(([t, v, none]) => `<div>${section(t, list(v, none))}</div>`).join('')}<div>${section('When', `<p>${day(a.when)}</p>`)}</div></div>
                    ${section('Evidence', observations(a.evidence.map(e => ({ ...e, details: {} }))))}${field('Note', area('note', i.note, 'rows="2" maxlength="2000" id="aem-item-note"'), i.reviewed_by ? `Decided by ${i.reviewed_by}, ${formatDate(i.reviewed_at)}` : '')}`,
                footer: `${i.status === 'new' ? '' : button('Reopen', 'undo', 'data-set="new"')}${button('Dismiss', 'close', 'data-set="dismissed"')}${button('Relevant', 'check', 'data-set="confirmed"')}${button('Escalate', 'warning', 'data-set="escalated"')}${i.finding_id ? button('Open finding', 'bug_report', `data-aem-finding="${i.finding_id}"`) : button('Create finding', 'add', 'data-set="finding"', 'primary')}`,
            };
        });
        box.addEventListener('click', event => {
            const to = event.target.closest('[data-set]')?.dataset.set;
            if (!to) return;
            const note = box.querySelector('#aem-item-note').value;
            box.aemDo(() => to === 'finding' ? own(`/relevance/${id}/create-finding`, 'POST', {}) : own(`/relevance/${id}`, 'PATCH', { status: to, note }), to === 'finding' ? 'The finding was created.' : '');
        });
    }

    // ---- Longer work and files ----
    async function work(label, call, done) {
        if (state.busy) return;
        const who = person, org = state.org;
        state.busy = label;
        showProgress($('aem-progress'), { label });
        $('aem-progress').hidden = false;
        pane().querySelectorAll('[data-aem="correlate"], [data-aem="evaluate"]').forEach(b => { b.disabled = true; });
        try { const result = await call(); if (who === person) done(result); } catch (error) { if (who === person) say(error.message, 'error'); } finally {
            if (who === person) { state.busy = ''; if (org === state.org && pane().style.display !== 'none') await refreshOrgs(); }
        }
    }
    async function refreshOrgs() { try { state.orgs = (await api('/orgs')).items; } catch { /* the next load reports it */ } show(); }
    const correlate = () => work('Comparing the inventory with the intelligence on this computer', () => own('/relevance/run', 'POST', {}), r => { say(`${number(r.new)} new items, ${number(r.applicability.new_findings)} new findings.`); state.tab = 'overview'; });
    const evaluate = () => work('Comparing the software with known vulnerabilities', () => own('/applicability/evaluate', 'POST', {}), r => say(r.ready ? `${number(r.evaluated)} CVEs evaluated, ${number(r.new_findings)} new findings.${r.limited ? ` ${number(r.limited)} less urgent ones were left out.` : ''}` : 'Vulnerability Intel is still being read. Try again in a moment.', r.ready ? 'success' : 'warning'));

    async function sendImport(form) {
        const problem = form.querySelector('.aem-problem'), submit = form.querySelector('[type="submit"]'), who = person;
        problem.hidden = true;
        submit.disabled = true;
        try {
            const result = await getJson(`/api/aem/orgs/${state.org}/imports`, { method: 'POST', body: new FormData(form) });
            if (who !== person) return;
            say(result.already_imported ? 'This file was imported before. Nothing changed.' : 'The file was imported.', result.already_imported ? 'info' : 'success');
            load();
        } catch (error) {
            problem.textContent = error.message;
            problem.hidden = false;
            submit.disabled = false;
        }
    }

    async function download(path, name) {
        try {
            const res = await fetch(`${typeof API_BASE === 'string' ? API_BASE : ''}/api/aem/orgs/${state.org}${path}`);
            if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail || `The download failed (HTTP ${res.status}).`);
            const url = URL.createObjectURL(await res.blob());
            Object.assign(document.createElement('a'), { href: url, download: name }).click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        } catch (error) { say(error.message, 'error'); }
    }

    const loadCatalog = () => formModal({
        title: 'Load Index File', save: 'Load', fields: `${field('Source', select('source', [['nuclei', 'cves.json of nuclei-templates'], ['nmap', 'script.db of an installed Nmap']], 'nuclei', 'Source'), '', true)}${field('File, up to 50 MB', '<input type="file" class="hd-input" name="file" required>', 'Replaces the earlier entries of this source.', true)}`,
        async send(_, form) { const r = await getJson('/api/aem/catalog', { method: 'POST', body: new FormData(form) }); say(`${number(r.entries)} entries loaded.`); reload(); },
    });

    async function loadVersions(cve, b) {
        b.disabled = true;
        try {
            const saved = name => localStorage.getItem(`ioc_${name}_key`)?.trim() || '';
            const r = await getJson('/api/poc/enrich', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ cve, nvd_key: saved('nvd'), refresh: false }) });
            if (r.nvd?.error) throw new Error(r.nvd.error);
            if (!r.nvd?.data?.found) throw new Error(`NVD has no entry for ${cve}.`);
            evaluate();
        } catch (error) { say(error.message, 'error'); b.disabled = false; }
    }

    const ACTIONS = {
        reload: () => state.orgs ? show() : open(), clear: () => { state.filters = {}; state.page = 0; show(); }, 'open-import': () => show('sources', 'import'), correlate, evaluate, 'new-org': () => editOrg(null), 'edit-org': () => editOrg(current()), 'new-asset': addAsset, 'new-tech': () => addTech(), 'new-finding': addFinding,
        'export-assets': () => download('/assets/export.csv', 'assets.csv'), 'export-vex': () => download('/applicability/vex.json', 'vex.cdx.json'), 'load-catalog': loadCatalog,
        async 'delete-org'() {
            const org = current();
            if (!await window.mantisConfirm({ title: 'Delete profile', message: `This removes "${org.name}" with all assets, findings, imports and history. It cannot be undone.`, confirmText: 'Delete', danger: true })) return;
            try { await api(`/orgs/${org.id}`, 'DELETE'); state.org = 0; state.tab = 'overview'; await open(); } catch (error) { say(error.message, 'error'); }
        },
    };
    async function quick(b, call) { b.disabled = true; try { await call(); reload(); } catch (error) { say(error.message, 'error'); b.disabled = false; } }

    // The dialogs are outside the page, so links between records are handled for the whole document.
    document.addEventListener('click', event => {
        const at = event.target.closest?.('[data-aem-asset], [data-aem-finding], [data-aem-item]');
        if (!at || !current()) return;
        const d = at.dataset;
        if (d.aemAsset) openAsset(Number(d.aemAsset)); else if (d.aemFinding) openFinding(Number(d.aemFinding)); else openItem(Number(d.aemItem));
    });

    function bind(root) {
        if (root.dataset.bound) return;
        root.dataset.bound = '1';
        root.addEventListener('click', event => {
            const b = event.target.closest('button');
            if (!b || b.disabled) return;
            const d = b.dataset;
            if (d.aem) ACTIONS[d.aem]();
            else if (d.aemTab) show(d.aemTab);
            else if (d.aemSub) show(state.tab, d.aemSub);
            else if (d.aemGo) show(d.aemGo, d.aemGoSub);
            else if (d.aemState) { show('findings', 'applicability'); state.filters = { state: d.aemState }; show(); }
            else if (d.aemPage) { state.page = Number(d.aemPage); load(); }
            else if (d.aemApprove) quick(b, () => own(`/assets/${d.aemApprove}/approval`, 'POST', { approval: 'approved' }));
            else if (d.aemExclude) quick(b, () => own(`/assets/${d.aemExclude}/approval`, 'POST', { approval: 'excluded' }));
            else if (d.aemDismiss) quick(b, () => own(`/relevance/${d.aemDismiss}`, 'PATCH', { status: 'dismissed' }));
            else if (d.aemRemoveTech) quick(b, () => own(`/technologies/${d.aemRemoveTech}`, 'DELETE'));
            else if (d.aemNvd) loadVersions(d.aemNvd, b);
            else if (d.aemDecide) own(`/applicability?${paged()}`).then(r => { const row = r.items.find(x => x.id === Number(d.aemDecide)); if (row) decideCve(row); else load(); }).catch(error => say(error.message, 'error'));
        });
        root.addEventListener('change', event => {
            if (event.target.id === 'aem-org') { Object.assign(state, { org: Number(event.target.value), filters: {}, page: 0 }); return show(); }
            if (event.target.name === 'format' && event.target.closest('#aem-import')) { $('aem-import-hint').textContent = HINTS[event.target.value]; $('aem-import-target').hidden = event.target.value !== 'sarif'; }
            if (event.target.closest('.aem-filters') && event.target.type !== 'search') filter();
        });
        root.addEventListener('input', event => { if (event.target.type === 'search') { clearTimeout(timer); timer = setTimeout(filter, 300); } });
        root.addEventListener('submit', event => { event.preventDefault(); if (event.target.id === 'aem-import') sendImport(event.target); else filter(); });
    }
    function filter() { const form = pane().querySelector('.aem-filters'); if (form) { clearTimeout(timer); state.filters = values(form); state.page = 0; load(); } }

    window.openAem = () => { const root = pane(); if (!root) return; bind(root); open(); };
    // Nothing of the previous person stays on the page or in memory.
    document.addEventListener('mantis:user-changed', () => {
        turn += 1; person += 1;
        clearTimeout(timer);
        state = fresh();
        if (!pane()) return;
        if (document.querySelector('.mantis-modal .aem-problem')) document.querySelector('.mantis-modal').mantisClose(true);
        pane().innerHTML = '';
        if (pane().style.display !== 'none' && window.MantisAuth?.getUser?.()) window.openAem();
    });
})();

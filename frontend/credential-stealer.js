/**
 * Stealer Intelligence: exposure explorer, watchlist, evidence sources, parsers, and jobs.
 * Uses the SIGMA layout classes and the shared hd-* classes (sigma-rules.css).
 */
(() => {
    const pane = document.getElementById('credential-stealer-pane');
    if (!pane) return;

    const PAGE_SIZE = 50;
    const FILE_TYPES = ['.txt', '.log', '.csv', '.zip', '.rar', '.7z'];
    const DAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];
    const ORIGINS = { local: 'Local path', upload: 'Upload', telegram: 'Telegram' };
    const TARGET_TYPES = { domain: 'Domain', email_domain: 'Email domain', keyword: 'Keyword' };
    const JOB_TYPES = { upload: 'Evidence import', local_folder: 'Local source scan', tg_sync: 'Telegram sync', manual_all: 'Full synchronization', weekly_auto: 'Scheduled synchronization' };
    const JOB_STATES = { queued: 'Queued', running: 'Running', completed: 'Completed', partial: 'Partial', paused: 'Paused', failed: 'Failed', cancelled: 'Cancelled', skipped: 'Skipped' };
    const TG_MODES = { all: 'All supported attachments', archives: 'Archives only', txt: 'Text logs only' };
    const SORTS = { last_seen_desc: 'Last observed', first_seen_desc: 'First observed', sightings_desc: 'Most sightings', domain_asc: 'Domain (A–Z)', family_asc: 'Stealer family (A–Z)' };
    const EMPTY_FILTERS = { q: '', family: '', source_name: '', source_type: '', date_from: '', date_to: '', watchlist_only: false, sort: 'last_seen_desc' };
    pane.setAttribute('data-ai-withheld', '');

    const state = {
        tab: 'overview', filters: { ...EMPTY_FILTERS }, page: 1, records: [],
        watchlist: [], sources: { local: [], telegram: [], settings: {}, schedule: {} },
        parsers: [], queue: [], jobs: [], openJob: '',
        files: [], upload: null, uploadResult: null, importParser: '',
    };

    // ---------------------------------------------------------------- helpers
    const $ = id => document.getElementById(id);
    const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const icon = name => `<span class="material-symbols-outlined" aria-hidden="true">${name}</span>`;
    const SPINNER = '<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span>';
    const num = v => Number(v || 0).toLocaleString();
    const plural = (n, word) => `${num(n)} ${word}${Number(n) === 1 ? '' : 's'}`;
    const isUpload = s => String(s.folder_path || '').startsWith('upload://');
    const when = v => {
        const d = v ? new Date(v) : null;
        return d && !Number.isNaN(d.getTime()) ? d.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '';
    };
    const duration = (from, to) => {
        const s = Math.max(0, Math.round((new Date(to || Date.now()) - new Date(from)) / 1000));
        if (!Number.isFinite(s)) return '';
        return s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
    };
    const badge = (kind, label) => `<span class="sigma-badge ${kind}">${esc(label)}</span>`;
    const empty = (glyph, title, text, action = '') => `<div class="hd-empty">${icon(glyph)}<h3>${esc(title)}</h3><p>${esc(text)}</p>${action ? `<p>${action}</p>` : ''}</div>`;
    const loading = text => `<div class="hd-empty">${SPINNER}<p>${esc(text)}</p></div>`;
    const failed = (err, action) => empty('error', 'Request failed', err.message, `<button type="button" class="sigma-btn-secondary" data-cs="${action}">${icon('refresh')} Try again</button>`);
    const button = (action, glyph, label, { id = '', cls = 'sigma-btn-secondary', disabled = false, title = '' } = {}) =>
        `<button type="button" class="${cls}" data-cs="${action}" ${id !== '' ? `data-id="${esc(id)}"` : ''} ${disabled ? 'disabled' : ''} ${title ? `title="${esc(title)}"` : ''}>${icon(glyph)} ${esc(label)}</button>`;
    const iconButton = (action, glyph, label, id, { danger = false, disabled = false } = {}) =>
        `<button type="button" class="sgm-icon-btn ${danger ? 'danger' : ''}" data-cs="${action}" data-id="${esc(id)}" title="${esc(label)}" aria-label="${esc(label)}" ${disabled ? 'disabled' : ''}>${icon(glyph)}</button>`;
    const facts = rows => `<dl class="hd-meta-list">${rows.filter(r => r[1] !== '' && r[1] !== null && r[1] !== undefined).map(([k, v, raw]) => `<dt>${esc(k)}</dt><dd>${raw ? v : esc(v)}</dd>`).join('')}</dl>`;
    const table = (heads, rows) => `<div class="hd-table-wrap dark-scroll"><table class="hd-table"><thead><tr>${heads.map(h => `<th scope="col">${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
    const options = (map, value, all) => `${all ? `<option value="">${esc(all)}</option>` : ''}${Object.entries(map).map(([k, v]) => `<option value="${esc(k)}" ${k === String(value) ? 'selected' : ''}>${esc(v)}</option>`).join('')}`;
    const field = (label, html, hint = '') => `<label class="cs-field"><span>${esc(label)}</span>${html}${hint ? `<small>${esc(hint)}</small>` : ''}</label>`;
    const check = (name, label, on) => `<label class="hd-check"><input type="checkbox" name="${name}" ${on ? 'checked' : ''}> ${esc(label)}</label>`;

    async function api(path, method = 'GET', body) {
        const opts = { method };
        if (body instanceof FormData) opts.body = body;
        else if (body !== undefined) { opts.headers = { 'Content-Type': 'application/json' }; opts.body = JSON.stringify(body); }
        let res;
        try { res = await fetch(`/api/credential-stealer${path}`, opts); }
        catch { throw new Error('MANTIS could not be reached. Check that the server is running.'); }
        if (!res.ok) {
            const detail = (await res.json().catch(() => ({}))).detail;
            throw new Error(typeof detail === 'string' ? detail : `The request failed (HTTP ${res.status}).`);
        }
        return res;
    }
    const getJson = async (path, method, body) => (await api(path, method, body)).json();

    // Only the newest request of each kind may update the page.
    const seq = {};
    const latest = key => { const n = seq[key] = (seq[key] || 0) + 1; return () => seq[key] === n; };

    let statusTimer = null;
    function say(message, kind = 'ok') {
        const box = $('cs-status');
        clearTimeout(statusTimer);
        box.className = `hd-alert ${kind}`;
        box.textContent = message;
        box.hidden = !message;
        if (message && kind !== 'error') statusTimer = setTimeout(() => { box.hidden = true; }, 7000);
        if (message) pane.scrollTop = 0;
    }
    const confirmAction = (title, message, confirmText) => window.mantisConfirm({ title, message, confirmText, danger: true });

    // ---------------------------------------------------------------- shell
    const TABS = [['overview', 'pie_chart', 'Overview'], ['explorer', 'manage_search', 'Exposure Explorer'], ['watchlist', 'track_changes', 'Watchlist'],
        ['sources', 'database', 'Sources'], ['parsers', 'code', 'Parsers'], ['jobs', 'checklist', 'Jobs']];
    const panel = (title, id, action = '') => `<section class="sigma-panel hd-panel"><div class="sigma-panel-header"><h3>${title}</h3>${action}</div><div id="${id}"></div></section>`;

    pane.innerHTML = `
        <header class="page-header"><div class="page-header-main">
            <div class="page-header-title-row"><span class="material-symbols-outlined page-header-icon" data-nav-icon-tab="credential-stealer" aria-hidden="true">key</span><h1 class="page-header-title">Stealer Intelligence</h1></div>
            <p class="page-header-description">Investigate credential exposure, analyze authorized stealer log evidence, and monitor affected assets.</p>
        </div></header>
        <div class="sigma-header-nav"><div class="mantis-tabs sigma-nav-tabs">${TABS.map(([id, glyph, label]) => `<button type="button" class="sigma-nav-tab ${id === 'overview' ? 'active' : ''}" data-cs-tab="${id}">${icon(glyph)} <span>${label}</span></button>`).join('')}</div></div>
        <div class="sigma-content-area">
            <div id="cs-status" class="hd-alert" role="status" hidden></div>
            <div class="sigma-view active" id="cs-view-overview"></div>

            <div class="sigma-view" id="cs-view-explorer">
                <form class="sigma-explorer-toolbar" id="cs-filters" role="search" aria-label="Exposure records">
                    <div class="sigma-filters-inputs-row">
                        <div class="sigma-search-wrap">${icon('search')}<input name="q" type="text" class="sigma-search-input" autocomplete="off" spellcheck="false" placeholder="Search domain, URL, account, IP address, or source..." aria-label="Search exposure records"></div>
                        <select name="family" class="sigma-filter-select" aria-label="Stealer family"><option value="">All Families</option></select>
                        <select name="source_name" class="sigma-filter-select" aria-label="Evidence source"><option value="">All Sources</option></select>
                        <select name="sort" class="sigma-filter-select" aria-label="Sort records">${options(SORTS, 'last_seen_desc')}</select>
                        <button type="button" class="sigma-btn-secondary hd-tool" data-cs="more-filters" aria-expanded="false" aria-controls="cs-more-filters">${icon('tune')} More Filters</button>
                        <button type="button" class="sigma-btn-secondary hd-tool" data-cs="reset-filters">Reset</button>
                    </div>
                    <div id="cs-more-filters" class="sigma-filters-inputs-row cs-more" hidden>
                        <select name="source_type" class="sigma-filter-select" aria-label="Import method">${options(ORIGINS, '', 'All Import Methods')}</select>
                        <label class="hd-check">Imported from <input type="date" name="date_from" class="hd-input"></label>
                        <label class="hd-check">to <input type="date" name="date_to" class="hd-input"></label>
                        ${check('watchlist_only', 'Watchlist matches only', false)}
                    </div>
                </form>
                <div class="cs-bar"><span id="cs-count" class="hd-muted" role="status"></span>
                    <div class="hd-pane-actions">${button('export', 'download', 'Export CSV', { title: 'Accounts, victim IPs and passwords are masked in this export' })}
                        <details class="hd-menu"><summary class="sgm-icon-btn" title="More actions" aria-label="More actions">${icon('more_vert')}</summary><div class="hd-menu-items">
                            <button type="button" data-cs="export-plain">${icon('visibility')} Export with passwords</button>
                            <button type="button" class="danger" data-cs="delete-by-source">${icon('delete')} Delete records by source</button></div></details></div></div>
                <div id="cs-records"></div>
                <div class="sigma-pagination-bar" id="cs-pager" style="display:none"><span class="sigma-pagination-info"></span><div class="sigma-pagination-controls"></div></div>
            </div>

            <div class="sigma-view" id="cs-view-watchlist">
                <div class="sigma-explorer-toolbar"><div class="sigma-filters-inputs-row">
                    <div class="sigma-search-wrap">${icon('search')}<input id="cs-wl-q" type="text" class="sigma-search-input" placeholder="Search assets or descriptions..." aria-label="Search monitored assets"></div>
                    <select id="cs-wl-type" class="sigma-filter-select" aria-label="Target type">${options(TARGET_TYPES, '', 'All Types')}</select>
                    <button type="button" class="sigma-btn-primary hd-tool" data-cs="add-asset">${icon('add')} Add Asset</button></div></div>
                <div class="cs-bar"><span id="cs-wl-count" class="hd-muted"></span><span class="hd-muted">Monitor only assets your organization owns or is authorized to monitor.</span></div>
                <div id="cs-watchlist"></div>
            </div>

            <div class="sigma-view" id="cs-view-sources">
                ${panel('Evidence Import', 'cs-import')}
                ${panel('Configured Sources', 'cs-sources', `<button type="button" class="sigma-btn-secondary" data-cs="add-source">${icon('add')} Add Source</button>`)}
                ${panel('Scheduling', 'cs-schedule')}
            </div>

            <div class="sigma-view" id="cs-view-parsers">
                <details class="sigma-panel hd-panel cs-queue" id="cs-queue-panel"><summary>Unrecognized evidence <span id="cs-queue-count" class="sigma-badge status">0 pending</span></summary><div id="cs-queue"></div></details>
                <div class="sigma-explorer-toolbar"><div class="sigma-filters-inputs-row">
                    <div class="sigma-search-wrap">${icon('search')}<input id="cs-pr-q" type="text" class="sigma-search-input" placeholder="Search parsers or formats..." aria-label="Search parsers"></div>
                    <select id="cs-pr-type" class="sigma-filter-select" aria-label="Parser type">${options({ builtin: 'Built-in', custom: 'Custom' }, '', 'All Types')}</select>
                    <button type="button" class="sigma-btn-primary hd-tool" data-cs="new-parser">${icon('add')} New Parser</button></div></div>
                <div id="cs-parsers"></div>
            </div>

            <div class="sigma-view" id="cs-view-jobs">
                <div class="sigma-explorer-toolbar"><div class="sigma-filters-inputs-row">
                    <div class="sigma-search-wrap">${icon('search')}<input id="cs-job-q" type="text" class="sigma-search-input" placeholder="Search job names or results..." aria-label="Search jobs"></div>
                    <select id="cs-job-status" class="sigma-filter-select" aria-label="Job status">${options(JOB_STATES, '', 'All Statuses')}</select>
                    <select id="cs-job-type" class="sigma-filter-select" aria-label="Job type">${options(JOB_TYPES, '', 'All Job Types')}</select>
                    <button type="button" class="sigma-btn-secondary hd-tool" data-cs="reload-jobs">${icon('refresh')} Refresh</button>
                    <button type="button" class="sigma-btn-secondary hd-tool" data-cs="clear-jobs">${icon('delete')} Clear Logs</button></div></div>
                <div id="cs-jobs"></div>
            </div>
        </div>
        <div id="cs-modal" data-ai-withheld></div>`;

    function showTab(id) {
        state.tab = id;
        pane.querySelectorAll('[data-cs-tab]').forEach(b => {
            b.classList.toggle('active', b.dataset.csTab === id);
            b.toggleAttribute('aria-current', b.dataset.csTab === id);
            if (b.dataset.csTab === id) b.scrollIntoView({ block: 'nearest', inline: 'nearest' });
        });
        pane.querySelectorAll('.sigma-content-area > .sigma-view').forEach(v => v.classList.toggle('active', v.id === `cs-view-${id}`));
        window.dispatchEvent(new Event('mantis:subtab'));
        return LOADERS[id]();
    }

    // ---------------------------------------------------------------- modal
    let modalReturn = null;
    let modalGuard = null;
    function openModal({ title, tag = '', body, footer = '', wide = false, guard = null }) {
        if (!$('cs-modal').classList.contains('active')) modalReturn = document.activeElement;
        modalGuard = guard;
        $('cs-modal').innerHTML = `<div class="sigma-modal-box ${wide ? '' : 'cs-dialog'}" role="dialog" aria-modal="true" aria-labelledby="cs-modal-title">
            <div class="sigma-modal-topbar"><div class="sigma-modal-topbar-left"><h3 id="cs-modal-title">${esc(title)}</h3>${tag}</div>
                <button type="button" class="sigma-btn-close-modal" id="cs-modal-close" data-cs="close-modal" title="Close" aria-label="Close">${icon('close')}</button></div>
            ${wide ? body : `<div class="cs-dialog-body dark-scroll">${body}</div>`}
            ${footer ? `<div class="sigma-modal-footer">${footer}</div>` : ''}</div>`;
        $('cs-modal').classList.add('active');
        ($('cs-modal').querySelector('[autofocus]') || $('cs-modal-close')).focus();
    }
    async function closeModal(force = false) {
        if (!force && modalGuard && !await modalGuard()) return;
        modalGuard = null;
        $('cs-modal').classList.remove('active');
        $('cs-modal').innerHTML = ''; // drops any revealed secret from the page
        state.openJob = '';
        if (modalReturn?.isConnected) modalReturn.focus();
    }
    const modalError = (form, err) => {
        const box = form.querySelector('.hd-alert');
        box.className = 'hd-alert error';
        box.textContent = err.message;
        box.hidden = false;
    };

    // ---------------------------------------------------------------- overview
    async function loadOverview() {
        const view = $('cs-view-overview');
        const current = latest('overview');
        if (!view.children.length) view.innerHTML = loading('Loading overview...');
        let ov, watch, jobs;
        try {
            [ov, watch, jobs] = await Promise.all([getJson('/overview'), getJson('/watchlist'), getJson('/jobs?limit=8')]);
        } catch (err) {
            if (current()) view.innerHTML = failed(err, 'reload-overview');
            return;
        }
        if (!current()) return;
        const m = ov.metrics;
        const card = (label, value, note) => `<div class="sigma-stat-card"><div class="info"><h4>${label}</h4><p class="number">${num(value)}</p><span class="hd-muted">${esc(note)}</span></div></div>`;
        const assets = watch.items.filter(w => w.hits_count).sort((a, b) => b.hits_count - a.hits_count).slice(0, 8);
        const none = text => `<p class="hd-muted cs-none">${text}</p>`;
        const chart = id => `<div class="dc-chart" id="${id}"></div>`;
        const identified = ov.families.filter(f => f.identified);
        const unidentified = ov.families.filter(f => !f.identified).reduce((sum, f) => sum + f.count, 0);
        const box = (title, html) => `<section class="sigma-panel"><div class="sigma-panel-header"><h3>${title}</h3></div>${html}</section>`;
        const events = [
            ...ov.recent_watchlist_hits.map(h => ({ at: h.first_seen, glyph: 'track_changes', text: `Watchlist exposure identified: ${h.domain || 'unknown domain'}`, act: 'record', id: h.id })),
            ...jobs.jobs.filter(j => j.status !== 'running').map(j => ({ at: j.finished_at || j.started_at, glyph: j.status === 'failed' ? 'error' : j.status === 'completed' ? 'check_circle' : 'info', text: `${JOB_TYPES[j.job_type] || j.job_type} ${jobLabel(j).toLowerCase()}: ${j.source_label}`, act: 'job', id: j.id })),
        ].sort((a, b) => String(b.at).localeCompare(String(a.at))).slice(0, 8);
        view.innerHTML = `
            <div class="sigma-stats-grid cs-stats">
                ${card('Exposure records', m.total_credentials, 'From imported evidence')}
                ${card('Unique domains', m.unique_domains, 'Affected services')}
                ${card('Watchlist hits', m.watchlist_hits, `${plural(m.watchlist_assets, 'monitored asset')}`)}
                ${card('Active sources', m.active_sources, 'Included in scheduled sync')}
                ${card('Active parsers', m.active_parsers, `${plural(m.pending_unparsed, 'unrecognized file')}`)}
            </div>
            <div class="sigma-stats-charts-row cs-charts">
                ${box('Records by stealer family', chart('cs-chart-family'))}
                ${box('Most affected domains', chart('cs-chart-domain'))}
                ${box('Records imported, last 30 days', chart('cs-chart-trend'))}
                ${box('Watchlist exposure', chart('cs-chart-watch'))}
            </div>
            ${box('Recent activity', events.length ? `<ul class="cs-activity">${events.map(e => `<li>${icon(e.glyph)}<button type="button" data-cs="${e.act}" data-id="${esc(e.id)}">${esc(e.text)}</button><time class="hd-muted">${esc(when(e.at))}</time></li>`).join('')}</ul>` : none('No activity yet.'))}`;
        const charts = window.MantisCharts;
        if (!charts) return;
        const go = (tab, label) => `<button type="button" class="sigma-btn-secondary" data-cs-tab-link="${tab}">${label}</button>`;
        const family = $('cs-chart-family'), noRecords = 'No records imported yet';
        if (identified.length) charts.doughnut(family, { labels: [...identified.map(f => f.family), 'Not identified'], values: [...identified.map(f => f.count), unidentified] });
        else if (unidentified) charts.empty(family, 'No stealer family identified', `${num(unidentified)} records come from lists and logs that do not name the malware.`);
        else charts.empty(family, noRecords, 'Import evidence to see which stealers it came from.', go('sources', 'Import Evidence'));
        charts.bar($('cs-chart-domain'), { labels: ov.top_domains.map(d => d.domain), datasets: [{ label: 'Records', data: ov.top_domains.map(d => d.count) }], horizontal: true, emptyText: m.total_credentials ? 'No record names a domain' : noRecords });
        const byDay = Object.fromEntries(ov.trend.map(t => [t.date, t.count]));
        const days = charts.dayRange(new Date(Date.now() - 29 * 864e5).toISOString().slice(0, 10), new Date().toISOString().slice(0, 10));
        charts.bar($('cs-chart-trend'), { labels: days, datasets: [{ label: 'Records', data: days.map(d => byDay[d] || 0) }], emptyText: m.total_credentials ? 'Nothing imported in the last 30 days' : noRecords });
        const watched = $('cs-chart-watch');
        if (assets.length) charts.bar(watched, { labels: assets.map(a => a.value), datasets: [{ label: 'Records', data: assets.map(a => a.hits_count) }], horizontal: true });
        else if (watch.items.length) charts.empty(watched, 'No exposure found', `${plural(watch.items.length, 'monitored asset')} checked against ${plural(m.total_credentials, 'record')}.`);
        else charts.empty(watched, 'Monitoring is not set up', 'Add the domains and accounts you want to watch.', go('watchlist', 'Open Watchlist'));
    }

    // ---------------------------------------------------------------- exposure explorer
    const filterForm = $('cs-filters');
    const filterQuery = () => Object.fromEntries(Object.entries(state.filters).filter(([, v]) => v));

    async function loadFacets() {
        try {
            const src = await getJson('/credentials/sources');
            const fill = (name, all, rows) => {
                const select = filterForm.elements[name];
                select.replaceChildren(new Option(all, ''), ...rows.map(([v, n, label]) => new Option(`${label || v} (${num(n)})`, v)));
                if (state.filters[name] && ![...select.options].some(o => o.value === state.filters[name])) select.add(new Option(state.filters[name], state.filters[name]));
                select.value = state.filters[name];
            };
            fill('family', 'All Families', src.families.map(f => [f.family, f.count, f.identified ? f.family : `Not identified: ${f.family}`]));
            const names = {};
            src.sources.forEach(s => { names[s.group_key] = (names[s.group_key] || 0) + s.count; });
            fill('source_name', 'All Sources', Object.entries(names));
        } catch { /* the result list reports the failure */ }
    }

    async function loadRecords() {
        const current = latest('records');
        const box = $('cs-records');
        if (!box.querySelector('table')) box.innerHTML = loading('Loading records...');
        else box.classList.add('cs-stale');
        let data;
        try {
            data = await getJson(`/credentials?${new URLSearchParams({ ...filterQuery(), limit: PAGE_SIZE, offset: (state.page - 1) * PAGE_SIZE })}`);
        } catch (err) {
            if (!current()) return;
            box.classList.remove('cs-stale');
            box.innerHTML = failed(err, 'reload-records');
            $('cs-count').textContent = '';
            window.renderPager($('cs-pager'), { page: 1, pageSize: PAGE_SIZE, total: 0 });
            return;
        }
        if (!current()) return;
        if (!data.items.length && data.total && state.page > 1) { state.page = Math.ceil(data.total / PAGE_SIZE); return loadRecords(); }
        box.classList.remove('cs-stale');
        state.records = data.items;
        const filtered = Object.keys(filterQuery()).length > 0;
        $('cs-count').textContent = `${plural(data.total, filtered ? 'matching record' : 'record')}`;
        if (data.total) {
            box.innerHTML = table(['Domain / URL', 'Account', 'Exposure', 'Stealer Family', 'Source', 'Last Observed', ''], data.items.map(r => {
                const sightings = Number(r.sightings || 1);
                const seenBadge = sightings > 1 ? badge('medium', `Re-seen (${sightings}×)`) : badge('status', 'New');
                return `<tr class="cs-click" data-cs="record" data-id="${r.id}">
                <td><strong class="hd-clip">${esc(r.domain || 'Unknown domain')}</strong><span class="hd-clip hd-mono" title="${esc(r.url)}">${esc(r.url)}</span></td>
                <td><span class="hd-clip hd-mono">${esc(r.account_masked ? (r.username || r.email || '—') : maskAccount(r.username || r.email))}</span></td>
                <td>${r.matched_watchlist ? badge('critical', 'Watchlist hit') : badge('status', 'Exposed')}</td>
                <td>${esc(r.stealer_family || 'Unknown')}</td>
                <td><span class="hd-clip" title="${esc(r.source_name)}">${esc(r.source_name)}</span></td>
                <td class="cs-nowrap" title="First observed: ${esc(when(r.first_seen) || 'Unknown')}">${esc(when(r.last_seen))} ${seenBadge}</td>
                <td>${iconButton('record', 'arrow_forward', 'Inspect record', r.id)}</td></tr>`;
            }));
        } else if (!filtered) {
            box.innerHTML = empty('database', 'No evidence imported', 'Import authorized evidence to start investigating exposure.', button('go-sources', 'upload_file', 'Import Evidence'));
        } else if (Object.keys(filterQuery()).join() === 'watchlist_only') {
            box.innerHTML = empty('track_changes', 'No watchlist matches', 'None of the stored records match a monitored asset.', button('go-watchlist', 'track_changes', 'Open Watchlist'));
        } else {
            box.innerHTML = empty('search', 'No matching records', 'Change the search or filters.', button('reset-filters', 'refresh', 'Reset Filters'));
        }
        window.renderPager($('cs-pager'), { page: state.page, pageSize: PAGE_SIZE, total: data.total, noun: 'records', onGo: p => { state.page = p; loadRecords(); } });
    }

    function maskAccount(value) {
        const v = String(value || '');
        if (!v) return '—';
        const at = v.lastIndexOf('@');
        const name = at > 0 ? v.slice(0, at) : v;
        return `${name.slice(0, name.length > 3 ? 2 : 1)}•••${at > 0 ? v.slice(at) : ''}`;
    }

    function applyFilters() {
        const f = filterForm.elements;
        for (const key of Object.keys(EMPTY_FILTERS)) state.filters[key] = key === 'watchlist_only' ? f[key].checked : f[key].value.trim();
        state.page = 1;
        return loadRecords();
    }
    function resetFilters() {
        filterForm.reset();
        for (const name of ['family', 'source_name', 'source_type']) filterForm.elements[name].value = '';
        if (filterForm.elements.sort) filterForm.elements.sort.value = 'last_seen_desc';
        return applyFilters();
    }
    let searchTimer = null;
    filterForm.addEventListener('submit', e => { e.preventDefault(); clearTimeout(searchTimer); applyFilters(); });
    filterForm.addEventListener('input', e => { if (e.target.name === 'q') { clearTimeout(searchTimer); searchTimer = setTimeout(applyFilters, 350); } });
    filterForm.addEventListener('change', e => { if (e.target.name !== 'q') applyFilters(); });

    let activeRecord = null;
    async function openRecord(id) {
        let r;
        try { r = await getJson(`/credentials/${id}`); } catch (err) { say(err.message, 'error'); return; }
        activeRecord = r;
        const section = (title, html) => `<h4 class="cs-section">${title}</h4>${html}`;
        const maskedAcct = r.account_masked ? (r.username || r.email || 'Not recorded') : maskAccount(r.username || r.email);
        const maskedIp = r.victim_ip || '';
        const sightings = Number(r.sightings || 1);
        const familyRow = r.is_malware_family
            ? `${esc(r.stealer_family)} <button type="button" class="sigma-btn-secondary cs-mini" data-cs="kb-family" data-id="${esc(r.stealer_family)}">Research in Malware &amp; Tools</button>`
            : `${esc(r.stealer_family || 'Unknown')} <span class="hd-muted">(format or generic label)</span>`;
        openModal({
            title: r.domain || 'Exposure record',
            tag: `${r.matched_watchlist ? badge('critical', 'Watchlist hit') : badge('status', 'Exposed')} ${sightings > 1 ? badge('medium', `Re-seen (${sightings}×)`) : badge('status', 'New')}`,
            body: `<div class="hd-alert warn">${icon('info')} <span>Reported stealer-log exposure does not confirm successful unauthorized access or active account compromise.</span></div>
                ${section('Exposure', facts([['URL', `<span class="hd-mono">${esc(r.url)}</span>`, true],
                ['Account (masked)', `<span class="hd-mono" id="cs-account" data-masked="${esc(maskedAcct)}">${esc(maskedAcct)}</span>`, true],
                ['Password', r.password_plain ? `<span class="hd-mono" id="cs-secret">${esc(r.password_plain)}</span> <button type="button" class="sigma-btn-secondary cs-mini" data-cs="reveal" data-id="${r.id}">Reveal</button>` : 'Not recorded', true],
                ['Stealer family', familyRow, true]]))}
                ${section('Evidence and provenance', facts([['Record reference', `CS-${r.id}`], ['Source', r.source_name], ['Import method', ORIGINS[r.source_type] || r.source_type], ['File', r.file_name], ['Parser', r.parser_name], ['First observed', when(r.first_seen)], ['Last observed', when(r.last_seen)], ['Sightings', plural(sightings, 'evidence file')]]))}
                ${maskedIp || r.victim_country || r.victim_os ? section('Affected device', facts([['IP address (masked)', maskedIp ? `<span class="hd-mono" id="cs-ip" data-masked="${esc(maskedIp)}">${esc(maskedIp)}</span>` : '', true], ['Country', window.MantisUtils.countries(r.victim_country), true], ['Operating system', r.victim_os]])) : ''}
                ${section('Watchlist', r.watchlist.length ? facts(r.watchlist.map(w => [TARGET_TYPES[w.target_type] || w.target_type, w.description ? `${w.value} (${w.description})` : w.value])) : '<p class="hd-muted">This record does not match a monitored asset.</p>')}
                ${section('Defensive remediation guidance', '<ul class="ca-points"><li>Force a password reset on the affected account and any services sharing the credential.</li><li>Revoke active sessions, refresh tokens, and OAuth grants.</li><li>Verify MFA enrollment and recent MFA factor changes.</li><li>Review authentication and IdP sign-in logs for suspicious activity.</li></ul>')}`,
            footer: `${window.CaseTools ? button('add-case', 'add', 'Add Redacted Evidence to Case', { id: r.id }) : ''}${r.domain ? button('ioc-domain', 'search', 'Prefill IOC Search', { id: r.domain }) : ''}${button('delete-record', 'delete', 'Delete Record', { id: r.id, cls: 'sigma-btn-danger' })}<button type="button" class="sigma-btn-secondary" data-cs="close-modal">Close</button>`,
        });
    }
    async function reveal(btn) {
        const secret = $('cs-secret'), acct = $('cs-account'), ip = $('cs-ip');
        if (btn.dataset.shown) {
            if (secret) secret.textContent = '••••••••';
            if (acct) acct.textContent = acct.dataset.masked || 'Not recorded';
            if (ip) ip.textContent = ip.dataset.masked || '';
            delete btn.dataset.shown;
            btn.textContent = 'Reveal';
            return;
        }
        try {
            const r = await getJson(`/credentials/${btn.dataset.id}?include_plaintext=true`);
            if (secret && !secret.isConnected) return;
            if (secret) secret.textContent = r.password_plain || 'Could not be decrypted';
            if (acct) acct.textContent = r.username || r.email || 'Not recorded';
            if (ip && r.victim_ip) ip.textContent = r.victim_ip;
            btn.dataset.shown = '1';
            btn.textContent = 'Hide';
        } catch (err) {
            btn.insertAdjacentHTML('afterend', `<div class="hd-alert error">${esc(err.message)}</div>`);
            btn.remove();
        }
    }
    function addRedactedToCase() {
        const r = activeRecord;
        if (!r || !window.CaseTools) return;
        const maskedAcct = r.account_masked ? (r.username || r.email || '') : maskAccount(r.username || r.email);
        const assets = (r.watchlist || []).map(w => `${TARGET_TYPES[w.target_type] || w.target_type}: ${w.value}`);
        closeModal(true);
        window.CaseTools.addToCase({
            title: 'Add redacted exposure metadata to case',
            open: 'evidence',
            notice: 'Only redacted exposure metadata is included. Passwords, tokens, raw logs, and unmasked personal identifiers are excluded.',
            items: [window.CaseTools.evidenceItem({
                kind: 'observation',
                title: `Redacted exposure CS-${r.id}${r.domain ? ` (${r.domain})` : ''}`,
                source: 'Credential Stealer',
                record_id: `cs:${r.id}`,
                collected_at: r.last_seen || r.first_seen || '',
                snapshot: {
                    evidence_type: 'redacted_credential_exposure',
                    record_ref: `CS-${r.id}`,
                    domain: r.domain || '',
                    masked_account: maskedAcct || 'Not recorded',
                    authorized_assets: assets,
                    source_identity: r.source_name || '',
                    stealer_family: r.is_malware_family ? r.stealer_family : 'Unidentified / format label',
                    first_observed: r.first_seen || '',
                    last_observed: r.last_seen || '',
                    sightings: Number(r.sightings || 1),
                    verification: 'Source-reported exposure; does not confirm unauthorized access or active account compromise',
                    remediation: 'Reset password, revoke sessions/tokens, review MFA, and inspect authentication logs.',
                },
            })],
        });
    }

    async function exportCsv(plain) {
        if (plain && !await confirmAction('Export with passwords', 'The file will contain unmasked passwords. Store it only where credential evidence is allowed, and delete it when you are done.', 'Export')) return;
        try {
            const res = await api('/credentials/export', 'POST', { ...filterQuery(), include_plaintext: plain });
            const url = URL.createObjectURL(await res.blob());
            Object.assign(document.createElement('a'), { href: url, download: 'mantis_stealer_credentials.csv' }).click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        } catch (err) { say(err.message, 'error'); }
    }

    async function openDeleteBySource() {
        let sources;
        try { ({ sources } = await getJson('/credentials/sources')); } catch (err) { say(err.message, 'error'); return; }
        openModal({
            title: 'Delete records by source',
            body: `<form id="cs-delete-form"><div class="hd-alert" hidden></div>${sources.length ? `<label class="hd-check cs-all"><input type="checkbox" data-cs-all> Select all</label><div class="cs-pick">${sources.map((s, i) => `<label class="hd-check"><input type="checkbox" name="source" value="${i}"> <span class="hd-clip" title="${esc(s.group_key)}">${esc(s.display_name)}</span><span class="hd-muted">${esc(ORIGINS[s.source_type] || s.source_type)}, ${plural(s.count, 'record')}</span></label>`).join('')}</div>` : '<p class="hd-muted">There are no records to delete.</p>'}</form>`,
            footer: `<button type="button" class="sigma-btn-secondary" data-cs="close-modal">Cancel</button><button type="submit" form="cs-delete-form" class="sigma-btn-danger" disabled>${icon('delete')} Delete Records</button>`,
        });
        const form = $('cs-delete-form');
        const submit = $('cs-modal').querySelector('[type="submit"]');
        form.onchange = e => {
            if ('csAll' in e.target.dataset) form.querySelectorAll('[name="source"]').forEach(b => { b.checked = e.target.checked; });
            submit.disabled = !form.querySelector('[name="source"]:checked');
        };
        form.onsubmit = async e => {
            e.preventDefault();
            const picked = [...form.querySelectorAll('[name="source"]:checked')].map(b => sources[b.value]);
            const total = picked.reduce((n, s) => n + s.count, 0);
            if (!await confirmAction('Delete records', `Permanently delete ${plural(total, 'record')} from ${plural(picked.length, 'source')}? This cannot be undone.`, 'Delete')) return;
            submit.disabled = true;
            try {
                const out = await getJson('/credentials/delete-batch', 'POST', { raw_sources: picked.flatMap(s => s.raw_sources) });
                closeModal(true);
                say(`Deleted ${plural(out.deleted_count, 'record')}.`);
                loadFacets();
                loadRecords();
            } catch (err) { modalError(form, err); submit.disabled = false; }
        };
    }

    // ---------------------------------------------------------------- watchlist
    async function loadWatchlist() {
        const current = latest('watchlist');
        if (!state.watchlist.length) $('cs-watchlist').innerHTML = loading('Loading assets...');
        try {
            const data = await getJson('/watchlist');
            if (!current()) return;
            state.watchlist = data.items;
            renderWatchlist();
        } catch (err) { if (current()) $('cs-watchlist').innerHTML = failed(err, 'reload-watchlist'); }
    }
    function renderWatchlist() {
        const q = $('cs-wl-q').value.trim().toLowerCase();
        const type = $('cs-wl-type').value;
        const rows = state.watchlist.filter(w => (!type || w.target_type === type) && `${w.value} ${w.description}`.toLowerCase().includes(q));
        $('cs-wl-count').textContent = plural(state.watchlist.length, 'monitored asset');
        $('cs-watchlist').innerHTML = rows.length ? table(['Asset', 'Type', 'Description', 'Exposure Hits', 'Last Checked', ''], rows.map(w => `<tr>
                <td><strong class="cs-asset">${esc(w.value)}</strong></td><td>${esc(TARGET_TYPES[w.target_type] || w.target_type)}</td>
                <td class="cs-wrap">${esc(w.description || '—')}</td>
                <td>${w.hits_count ? `<button type="button" class="cs-link" data-cs="asset-hits" data-id="${w.id}" title="Show matching records">${badge('critical', num(w.hits_count))}</button>` : '0'}</td>
                <td class="cs-nowrap">${esc(when(w.last_checked_at) || 'Not checked yet')}</td>
                <td>${iconButton('delete-asset', 'delete', `Stop monitoring ${w.value}`, w.id, { danger: true })}</td></tr>`))
            : state.watchlist.length ? empty('search', 'No matching assets', 'Change the search or type filter.')
                : empty('track_changes', 'No monitored assets', 'Add a domain, email domain, or keyword. Stored records are checked right away, and new evidence as it is imported.', button('add-asset', 'add', 'Add Asset'));
    }
    function openAddAsset() {
        const hints = { domain: 'Matches this domain and its subdomains.', email_domain: 'Matches accounts that use this email domain.', keyword: 'Matches any domain, URL, or account that contains this text.' };
        openModal({
            title: 'Add monitored asset',
            body: `<form id="cs-asset-form" class="cs-form"><div class="hd-alert" hidden></div>
                ${field('Target type', `<select name="target_type" class="sigma-filter-select">${options(TARGET_TYPES, 'domain')}</select>`, hints.domain)}
                ${field('Target value', '<input name="value" class="hd-input" required autofocus autocomplete="off" spellcheck="false" placeholder="example.com">')}
                ${field('Description (optional)', '<input name="description" class="hd-input" maxlength="240">')}
                <p class="hd-muted">Monitor only assets your organization owns or is authorized to monitor.</p></form>`,
            footer: `<button type="button" class="sigma-btn-secondary" data-cs="close-modal">Cancel</button><button type="submit" form="cs-asset-form" class="sigma-btn-primary">Add Asset</button>`,
        });
        const form = $('cs-asset-form');
        form.elements.target_type.onchange = e => { form.querySelector('small').textContent = hints[e.target.value]; };
        submitForm(form, async f => {
            const out = await getJson('/watchlist', 'POST', { target_type: f.target_type.value, value: f.value.value, description: f.description.value });
            say(`${out.value} added. ${plural(out.hits_count, 'stored record')} ${out.hits_count === 1 ? 'matches' : 'match'}.`);
            loadWatchlist();
        });
    }
    /** Runs `save` on submit, shows errors inside the dialog, and closes it on success. */
    function submitForm(form, save) {
        form.onsubmit = async e => {
            e.preventDefault();
            const submit = $('cs-modal').querySelector('[type="submit"]');
            submit.disabled = true;
            try { await save(form.elements); if (form.isConnected) closeModal(true); }
            catch (err) { if (form.isConnected) modalError(form, err); else say(err.message, 'error'); }
            finally { submit.disabled = false; }
        };
    }

    // ---------------------------------------------------------------- sources
    async function loadSources() {
        const current = latest('sources');
        renderImport();
        if (!state.parsers.length) loadParsers().then(renderImport);
        if (!$('cs-sources').children.length) $('cs-sources').innerHTML = loading('Loading sources...');
        try {
            const data = await getJson('/sources');
            if (!current()) return;
            state.sources = data;
            renderSources();
            renderSchedule();
            const busy = [...data.local, ...data.telegram].some(s => ['scanning', 'syncing', 'stopping'].includes(s.status));
            if (busy) poll();
        } catch (err) { if (current()) { $('cs-sources').innerHTML = failed(err, 'reload-sources'); $('cs-schedule').innerHTML = '<p class="hd-muted">Scheduler status is unavailable.</p>'; } }
    }

    function renderImport() {
        const box = $('cs-import');
        const busy = state.upload;
        const advancedOpen = box.querySelector('details')?.open;
        const size = state.files.reduce((n, f) => n + f.size, 0);
        const enabled = state.parsers.filter(p => p.enabled);
        const r = state.uploadResult;
        const kind = r && ({ completed: 'ok', failed: 'error', cancelled: 'info' }[r.status] || 'warn');
        box.innerHTML = `
            <div class="hd-dropzone ${state.files.length ? 'staged' : ''}" id="cs-drop">${busy ? SPINNER : icon('upload_file')}
                <div><strong>${busy ? esc(busy.name) : state.files.length ? esc(state.files.length === 1 ? state.files[0].name : plural(state.files.length, 'file')) : 'Drop authorized evidence here'}</strong>
                    <span>${busy ? (busy.cancelling ? 'Cancelling after the current step...' : 'Keep this tab open until the import finishes.') : state.files.length ? `${(size / 1048576).toFixed(1)} MB selected` : `Supported formats: ${FILE_TYPES.join(', ')}`}</span></div>
                <input type="file" id="cs-files" multiple accept="${FILE_TYPES.join(',')}" hidden>
                <button type="button" class="sigma-btn-secondary" data-cs="choose-files" ${busy ? 'disabled' : ''}>Choose Files</button>
                ${state.files.length && !busy ? '<button type="button" class="sigma-btn-secondary" data-cs="clear-files">Clear</button>' : ''}
                ${busy ? `<button type="button" class="sigma-btn-secondary" data-cs="cancel-import" ${busy.cancelling ? 'disabled' : ''}>${icon('cancel')} Cancel Import</button>` : `<button type="button" class="sigma-btn-primary" data-cs="import" ${state.files.length ? '' : 'disabled'}>Import</button>`}</div>
            <div id="cs-import-progress" class="cs-import-progress" ${busy || r ? '' : 'hidden'}></div>
            <details ${advancedOpen ? 'open' : ''}><summary>Advanced</summary>${field('Parser', `<select id="cs-import-parser" class="sigma-filter-select"><option value="">Detect automatically (recommended)</option>${enabled.map(p => `<option ${p.name === state.importParser ? 'selected' : ''}>${esc(p.name)}</option>`).join('')}</select>`, 'If the chosen parser finds nothing, MANTIS falls back to automatic detection.')}</details>
            ${r ? `<div class="hd-alert ${kind}" role="status"><div><strong>${esc(plural(r.creds_found, 'record'))} found, ${num(r.creds_new)} new.</strong> ${r.unparsed_files ? `${esc(plural(r.unparsed_files, 'file'))} not recognized. <button type="button" class="cs-link" data-cs="go-queue">Review in Parsers</button>` : ''}
                ${r.error ? `<div>${esc(r.error)}</div>` : ''}${r.creds_found ? '<button type="button" class="cs-link" data-cs="go-explorer">Open Exposure Explorer</button>' : ''}</div></div>` : ''}`;
        if (busy) renderImportProgress();
        else if (r) MantisUtils.showProgress($('cs-import-progress'), { ...r.progress, state: { failed: 'failed', cancelled: 'cancelled', skipped: 'failed' }[r.status] || 'completed', label: JOB_STATES[r.status] || r.status });
    }
    function stageFiles(list) {
        const files = [...list];
        const bad = files.filter(f => !FILE_TYPES.some(ext => f.name.toLowerCase().endsWith(ext)));
        state.files = files.filter(f => !bad.includes(f));
        state.uploadResult = null;
        renderImport();
        if (bad.length) say(`Not added: ${bad.map(f => f.name).join(', ')}. Supported formats: ${FILE_TYPES.join(', ')}.`, 'error');
    }
    const guardUnload = e => { e.preventDefault(); e.returnValue = ''; };
    // The bar shows measured work only: bytes sent while uploading, then the evidence bytes parsed by the server.
    function renderImportProgress() {
        const up = state.upload;
        const box = $('cs-import-progress');
        if (!up || !box) return;
        const files = up.total > 1 ? `${num(Math.min(up.processed + 1, up.total))} of ${num(up.total)} files` : '1 file';
        MantisUtils.showProgress(box, {
            percent: up.percent, label: up.cancelling ? 'Cancelling' : up.stage,
            detail: [up.file, up.detail, files, up.found ? `${plural(up.found, 'record')} found` : ''].filter(Boolean).join(' · '),
            meta: `Elapsed ${duration(up.started)}`,
        });
    }
    function sendFiles(form, up) {
        return new Promise((resolve, reject) => {
            const xhr = up.xhr = new XMLHttpRequest();
            xhr.open('POST', '/api/credential-stealer/sources/upload');
            xhr.responseType = 'json';
            xhr.upload.onprogress = e => {
                if (!e.lengthComputable) return;
                Object.assign(up, { percent: e.loaded / e.total * 100, detail: `${MantisUtils.formatBytes(e.loaded)} of ${MantisUtils.formatBytes(e.total)}` });
                renderImportProgress();
            };
            xhr.upload.onload = () => { Object.assign(up, { sent: true, percent: null, stage: 'Preparing evidence', detail: '' }); renderImportProgress(); };
            xhr.onload = () => {
                const body = xhr.response;
                if (xhr.status >= 200 && xhr.status < 300 && body) resolve(body);
                else reject(new Error(typeof body?.detail === 'string' ? body.detail : `The import failed (HTTP ${xhr.status}).`));
            };
            xhr.onerror = () => reject(new Error('The connection to MANTIS was lost during the import.'));
            xhr.onabort = () => resolve({ status: 'cancelled', error: 'The upload was cancelled. Nothing was imported.', creds_found: 0, creds_new: 0, unparsed_files: 0 });
            xhr.send(form);
        });
    }
    async function importFiles() {
        if (state.upload || !state.files.length) return;
        const form = new FormData();
        const jobId = `cs-${[...crypto.getRandomValues(new Uint8Array(5))].map(b => b.toString(16).padStart(2, '0')).join('')}`;
        state.files.forEach(f => form.append('files', f));
        form.append('job_id', jobId);
        if (state.importParser) form.append('parser_name', state.importParser);
        const name = state.files.length === 1 ? state.files[0].name : plural(state.files.length, 'file');
        const up = state.upload = { jobId, name, stage: 'Uploading', file: state.files.length === 1 ? name : '', detail: '', percent: 0, processed: 0, total: state.files.length, found: 0, started: Date.now() };
        state.uploadResult = null;
        renderImport();
        window.addEventListener('beforeunload', guardUnload);
        const clock = setInterval(renderImportProgress, 1000);
        let polling = false;
        const poller = setInterval(async () => {
            if (!up.sent || polling) return;
            polling = true;
            try {
                const job = (await getJson('/jobs?limit=20&status=running&job_type=upload')).jobs.find(j => j.id === jobId);
                if (job && state.upload === up) {
                    Object.assign(up, { stage: job.stage || 'Preparing evidence', file: job.current_file || up.file, detail: job.stage_detail, percent: progressOf(job), processed: job.files_processed, found: job.creds_found });
                    renderImportProgress();
                }
            } catch { /* the upload request reports the outcome */ }
            polling = false;
        }, 700);
        let result;
        try {
            result = await sendFiles(form, up);
            if (result.status !== 'cancelled') state.files = [];
        } catch (err) {
            result = { status: 'failed', error: err.message, creds_found: up.found, creds_new: 0, unparsed_files: 0 };
        }
        clearInterval(clock);
        clearInterval(poller);
        window.removeEventListener('beforeunload', guardUnload);
        state.uploadResult = { ...result, progress: { percent: up.percent, detail: name, meta: `Elapsed ${duration(up.started)}` } };
        state.upload = null;
        renderImport();
        if (state.tab === 'sources') loadSources();
    }
    async function cancelImport() {
        const up = state.upload;
        if (!up || up.cancelling) return;
        if (!up.sent) { up.xhr.abort(); return; }
        up.cancelling = true;
        renderImport();
        try { await api(`/jobs/${up.jobId}/cancel`, 'POST'); }
        catch (err) {
            if (state.upload !== up) return;
            up.cancelling = false;
            renderImport();
            say(err.message, 'error');
        }
    }

    const SOURCE_STATES = { ready: ['valid', 'Ready'], idle: ['status', 'Not synced yet'], scanning: ['status', 'Scanning'], syncing: ['status', 'Syncing'], stopping: ['status', 'Stopping'], paused: ['medium', 'Paused'], error: ['critical', 'Error'], unparsed: ['medium', 'Not recognized'] };
    const sourceState = s => badge(...(SOURCE_STATES[s.status] || ['status', s.status]));
    function renderSources() {
        const { local, telegram } = state.sources;
        const folders = local.filter(s => !isUpload(s));
        const uploads = local.filter(isUpload);
        const rows = [
            ...folders.map(s => `<tr><td><strong class="hd-clip">${esc(s.label)}</strong><span class="hd-clip hd-mono" title="${esc(s.folder_path)}">${esc(s.folder_path)}</span></td><td>Local path</td>
                <td>${s.auto_weekly ? 'Enabled' : 'Manual only'}</td><td class="cs-nowrap">${esc(when(s.last_scanned_at) || 'Never')}</td><td>${sourceState(s)}</td>
                <td><div class="sgm-row-actions">${iconButton('scan-local', 'sync', `Scan ${s.label}`, s.id, { disabled: s.status === 'scanning' })}${iconButton('delete-local', 'delete', `Remove ${s.label}`, s.id, { danger: true, disabled: s.status === 'scanning' })}</div></td></tr>`),
            ...telegram.map(s => {
                const busy = ['syncing', 'stopping'].includes(s.status);
                return `<tr><td><strong class="hd-clip">${esc(s.title || `@${s.username}`)}</strong><span class="hd-clip">@${esc(s.username)}</span>${s.last_error ? `<span class="cs-wrap hd-muted">${esc(s.last_error)}</span>` : ''}</td><td>Telegram</td>
                <td>Enabled</td><td class="cs-nowrap">${esc(when(s.last_synced_at) || 'Never')}</td><td>${sourceState(s)}</td>
                <td><div class="sgm-row-actions">${busy ? iconButton('stop-tg', 'stop', `Stop @${s.username}`, s.id, { disabled: s.status === 'stopping' }) : iconButton('sync-tg', 'sync', `Sync @${s.username}`, s.id)}${iconButton('delete-tg', 'delete', `Remove @${s.username}`, s.id, { danger: true, disabled: busy })}</div></td></tr>`;
            }),
        ];
        const open = $('cs-sources').querySelector('details')?.open;
        $('cs-sources').innerHTML = (rows.length ? table(['Source', 'Type', 'Scheduled Sync', 'Last Synchronized', 'Status', ''], rows)
            : empty('folder_open', 'No configured sources', 'Import files above, or add an authorized evidence location to synchronize it.'))
            + (uploads.length ? `<details ${open ? 'open' : ''}><summary>Import history (${uploads.length})</summary>${table(['File', 'Records', 'Last Imported', 'Status', ''], uploads.map(s => `<tr><td><span class="hd-clip">${esc(s.label.replace(/^Uploaded: /, ''))}</span></td><td>${num(s.total_creds)}</td><td class="cs-nowrap">${esc(when(s.last_scanned_at))}</td><td>${sourceState(s)}</td><td>${iconButton('delete-local', 'delete', 'Remove from history', s.id, { danger: true })}</td></tr>`))}</details>` : '');
    }

    function renderSchedule() {
        const { schedule: sc, settings: s, local, telegram } = state.sources;
        const kinds = { healthy: 'valid', running: 'status', attention: 'medium', stopped: 'critical' };
        const eligible = local.filter(x => !isUpload(x)).length + telegram.length;
        const open = $('cs-schedule').querySelector('details')?.open;
        $('cs-schedule').innerHTML = `
            <div class="hd-action-row"><div>${badge(kinds[sc.state] || 'status', sc.state)} <span class="hd-muted">${esc(sc.message)}</span></div>
                ${button('sync-all', 'sync', 'Synchronize Now', { disabled: !eligible || sc.state === 'running', title: eligible ? '' : 'Add a source first' })}</div>
            ${facts([['Automation', sc.enabled ? 'Enabled' : 'Disabled'], ['Schedule', `Every ${sc.day} at ${String(sc.hour).padStart(2, '0')}:00`], ['Time zone', sc.timezone],
                ['Last run', sc.last_run ? `${when(sc.last_run)}${sc.last_status ? ` (${(JOB_STATES[sc.last_status] || sc.last_status).toLowerCase()})` : ''}` : 'Never'],
                ['Next run', sc.next_run === 'due' ? 'Within a few minutes' : when(sc.next_run) || 'Not scheduled']])}
            <details ${open ? 'open' : ''}><summary>Schedule and processing settings</summary><form id="cs-settings" class="cs-form cs-form-grid">
                ${check('weekly_enabled', 'Synchronize sources every week', s.weekly_enabled)}
                ${field('Day', `<select name="weekly_day" class="sigma-filter-select">${DAYS.map(d => `<option ${d === s.weekly_day ? 'selected' : ''}>${d}</option>`).join('')}</select>`)}
                ${field('Hour (UTC)', `<input type="number" name="weekly_hour_utc" class="hd-input" min="0" max="23" required value="${esc(s.weekly_hour_utc)}">`)}
                ${field('Largest attachment (MB)', `<input type="number" name="max_archive_mb" class="hd-input" min="10" max="2048" required value="${esc(s.max_archive_mb)}">`)}
                ${field('Most files per sync', `<input type="number" name="max_files_per_sync" class="hd-input" min="10" max="5000" required value="${esc(s.max_files_per_sync)}">`)}
                ${field('Retention (days, 0 = disabled)', `<input type="number" name="retention_days" class="hd-input" min="0" max="3650" value="${esc(s.retention_days || 0)}">`, 'Optional. Disabled by default. Applies to stored cs_credentials older than this age based on last observed date.')}
                ${check('auto_ai_parse', 'Let MANTIS AI propose parsers for unrecognized files (redacted excerpts only, when AI is available)', s.auto_ai_parse)}
                ${check('ephemeral_delete_archives', 'Remove downloaded attachments after processing', s.ephemeral_delete_archives)}
                ${check('delete_after_parse', 'Delete original local evidence after it is parsed', s.delete_after_parse)}
                <div class="hd-pane-actions"><button class="sigma-btn-secondary">${icon('save')} Save Settings</button>
                    <button type="button" class="sigma-btn-secondary" data-cs="retention-preview">${icon('visibility')} Preview affected records</button>
                    <button type="button" class="sigma-btn-danger" data-cs="retention-run">${icon('delete')} Run retention cleanup</button></div>
                <p id="cs-retention-note" class="hd-muted" role="status"></p></form></details>`;
        const form = $('cs-settings');
        form.onsubmit = async e => {
            e.preventDefault();
            const body = {};
            for (const el of form.elements) if (el.name) body[el.name] = el.type === 'checkbox' ? el.checked : el.type === 'number' ? Number(el.value) : el.value;
            if (body.delete_after_parse && !s.delete_after_parse && !await confirmAction('Delete original evidence', 'After each scan, MANTIS will permanently delete local evidence files it parsed successfully. Continue?', 'Turn On')) return;
            try { await api('/settings', 'POST', body); say('Settings saved.'); loadSources(); } catch (err) { say(err.message, 'error'); }
        };
    }

    function openAddSource() {
        openModal({
            title: 'Add evidence source',
            body: `<form id="cs-source-form" class="cs-form"><div class="hd-alert" hidden></div>
                ${field('Source type', `<select name="kind" class="sigma-filter-select">${options({ local: 'Folder or file on the MANTIS host', telegram: 'Telegram channel' }, 'local')}</select>`)}
                <div data-kind="local" class="cs-form">
                    ${field('Path', '<input name="path" id="cs-local-path-input" class="hd-input hd-mono" autocomplete="off" spellcheck="false">')}
                    <div class="hd-pane-actions"><button type="button" class="sigma-btn-secondary" id="cs-browse-folder-btn" data-cs="browse" data-id="folder">${icon('folder_open')} Choose Folder</button><button type="button" class="sigma-btn-secondary" id="cs-browse-file-btn" data-cs="browse" data-id="file">${icon('article')} Choose File</button></div>
                    ${field('Name (optional)', '<input name="label" id="cs-local-label-input" class="hd-input" maxlength="120">')}
                    ${check('auto_weekly', 'Include in scheduled synchronization', true)}
                    <details><summary>Advanced</summary><div class="cs-form">${check('recursive', 'Include subfolders', true)}${check('delete_after_parse', 'Delete original files after they are parsed', false)}</div></details>
                </div>
                <div data-kind="telegram" class="cs-form" hidden>
                    ${field('Channel', '<input name="username" class="hd-input" autocomplete="off" spellcheck="false" placeholder="@channel">', 'Uses the Telegram account configured in Settings. External links in messages are not followed.')}
                    ${field('Content', `<select name="download_mode" class="sigma-filter-select">${options(TG_MODES, 'all')}</select>`)}
                    ${field('Messages per sync', '<input type="number" name="max_messages" class="hd-input" min="0" max="100000" value="0">', '0 reads until the channel is up to date.')}
                </div>
                <p class="hd-muted">Add only evidence locations you are authorized to process.</p></form>`,
            footer: '<button type="button" class="sigma-btn-secondary" data-cs="close-modal">Cancel</button><button type="submit" form="cs-source-form" class="sigma-btn-primary">Add and Scan</button>',
        });
        const form = $('cs-source-form');
        form.elements.kind.onchange = e => {
            form.querySelectorAll('[data-kind]').forEach(d => { d.hidden = d.dataset.kind !== e.target.value; });
            $('cs-modal').querySelector('[type="submit"]').textContent = e.target.value === 'local' ? 'Add and Scan' : 'Add Source';
        };
        window.DeploymentMode?.enhanceFeatureViews?.();
        submitForm(form, async f => {
            if (f.kind.value === 'local') {
                if (f.delete_after_parse.checked && !await confirmAction('Delete original evidence', 'MANTIS will permanently delete files from this location after parsing them. Continue?', 'Continue')) throw new Error('The source was not added.');
                await api('/sources/local', 'POST', { folder_path: f.path.value, label: f.label.value, recursive: f.recursive.checked, auto_weekly: f.auto_weekly.checked, delete_after_parse: f.delete_after_parse.checked });
                say('Source added. The scan is running; see Jobs for progress.');
            } else {
                await api('/sources/telegram', 'POST', { username: f.username.value, download_mode: f.download_mode.value, max_messages: Number(f.max_messages.value) || 0 });
                say('Source added. Synchronize it when you are ready.');
            }
            loadSources();
        });
    }
    async function browse(btn) {
        const form = btn.closest('form');
        form.querySelectorAll('[data-cs="browse"]').forEach(b => { b.disabled = true; });
        try {
            const out = await getJson(`/browse-${btn.dataset.id}`, 'POST');
            if (out.error) throw new Error(out.error);
            if (out.path) form.elements.path.value = out.path;
        } catch (err) { modalError(form, err); }
        finally { form.querySelectorAll('[data-cs="browse"]').forEach(b => { b.disabled = false; }); }
    }

    // ---------------------------------------------------------------- parsers
    async function loadParsers() {
        const current = latest('parsers');
        if (!state.parsers.length) $('cs-parsers').innerHTML = loading('Loading parsers...');
        try {
            const data = await getJson('/parsers');
            if (!current()) return;
            state.parsers = data.parsers;
            state.queue = data.unparsed_queue;
            renderParsers();
            renderQueue();
        } catch (err) { if (current()) $('cs-parsers').innerHTML = failed(err, 'reload-parsers'); }
    }
    function renderParsers() {
        const q = $('cs-pr-q').value.trim().toLowerCase();
        const type = $('cs-pr-type').value;
        const rows = state.parsers.filter(p => (!type || (type === 'builtin') === Boolean(p.is_builtin)) && `${p.name} ${p.stealer_family}`.toLowerCase().includes(q));
        $('cs-parsers').innerHTML = rows.length ? table(['Parser', 'Family / Format', 'Type', 'Records Matched', 'Status', ''], rows.map(p => `<tr class="cs-click" data-cs="parser" data-id="${p.id}">
            <td><strong>${esc(p.name)}</strong></td><td>${esc(p.stealer_family)}</td><td>${p.is_builtin ? 'Built-in' : 'Custom'}</td><td>${num(p.matches_count)}</td>
            <td>${p.enabled ? badge('valid', 'Active') : badge('status', 'Disabled')}</td>
            <td><div class="sgm-row-actions">${p.is_builtin ? '' : iconButton('delete-parser', 'delete', `Delete ${p.name}`, p.id, { danger: true })}${iconButton('parser', 'arrow_forward', `Inspect ${p.name}`, p.id)}</div></td></tr>`))
            : empty('search', 'No matching parsers', 'Change the search or type filter.');
    }
    function renderQueue() {
        const n = state.queue.length;
        $('cs-queue-count').textContent = `${num(n)} pending`;
        $('cs-queue-count').className = `sigma-badge ${n ? 'medium' : 'status'}`;
        $('cs-queue').innerHTML = n ? `<div class="hd-action-row"><span class="hd-muted">Values in these excerpts are replaced with placeholders.</span>${button('dismiss-all', 'close', 'Dismiss All')}</div>
            ${table(['File', 'Source', 'Queued', ''], state.queue.map(u => `<tr><td><span class="hd-clip">${esc(u.file_name)}</span></td><td><span class="hd-clip" title="${esc(u.source_name)}">${esc(u.source_name)}</span></td><td class="cs-nowrap">${esc(when(u.created_at))}</td>
                <td><div class="sgm-row-actions">${button('parser-from-queue', 'add', 'Create Parser', { id: u.id })}${iconButton('dismiss', 'close', 'Dismiss', u.id)}</div></td></tr>`))}`
            : '<p class="hd-muted">No files are waiting for a parser.</p>';
    }

    function highlightPattern(pattern) {
        const token = /(\(\?P<\w+>|\(\?[:=!im]+\)?|[()])|(\[(?:\\.|[^\]\\])*\])|(\\.)|([*+?|^$]|\{\d+,?\d*\})/g;
        let out = '', at = 0;
        for (const m of pattern.matchAll(token)) {
            out += esc(pattern.slice(at, m.index)) + `<span class="${m[1] ? 'hljs-keyword' : m[2] ? 'hljs-string' : m[3] ? 'hljs-number' : 'hljs-literal'}">${esc(m[0])}</span>`;
            at = m.index + m[0].length;
        }
        return out + esc(pattern.slice(at));
    }

    /** One workspace for inspecting, testing, editing, and creating parsers. */
    function openParser(p = {}) {
        const locked = Boolean(p.is_builtin);
        const saved = p.id !== undefined;
        const modes = { block_regex: 'Multi-line block', line_regex: 'Single line' };
        const start = { name: '', stealer_family: '', description: '', mode: 'block_regex', pattern: '', sample_text: '', ...p };
        openModal({
            title: saved ? p.name : 'New parser', wide: true,
            tag: saved ? badge('status', locked ? 'Built-in, read-only' : 'Custom') : '',
            guard: async () => {
                const f = $('cs-parser-form')?.elements;
                const dirty = f && !locked && (f.pattern.value !== start.pattern || f.name.value !== start.name);
                return !dirty || confirmAction('Discard changes', 'This parser has unsaved changes.', 'Discard');
            },
            body: `<form id="cs-parser-form" class="sigma-modal-split-body">
                <aside class="sigma-modal-left-meta dark-scroll cs-form">
                    ${locked ? facts([['Family / format', p.stealer_family], ['Matching', modes[p.mode]], ['Status', p.enabled ? 'Active' : 'Disabled'], ['Records matched', num(p.matches_count)], ['Description', p.description], ['Provenance', 'Included with MANTIS']]) : `
                    ${field('Name', `<input name="name" class="hd-input" required maxlength="100" value="${esc(start.name)}" ${saved ? 'readonly' : 'autofocus'}>`)}
                    ${field('Family / format', `<input name="stealer_family" class="hd-input" maxlength="64" value="${esc(start.stealer_family)}" placeholder="Custom">`)}
                    ${field('Matching', `<select name="mode" class="sigma-filter-select">${options(modes, start.mode)}</select>`)}
                    ${field('Description', `<input name="description" class="hd-input" maxlength="300" value="${esc(start.description)}">`)}
                    ${saved ? facts([['Status', p.enabled ? 'Active' : 'Disabled'], ['Records matched', num(p.matches_count)], ['Created', when(p.created_at)]]) : ''}`}
                    ${field('Test input', `<textarea name="sample_text" class="hd-input hd-mono cs-sample" spellcheck="false" placeholder="Paste synthetic or redacted sample text...">${esc(start.sample_text)}</textarea>`)}
                    <div class="hd-pane-actions" id="cs-parser-tools"><button type="button" class="sigma-btn-secondary" data-cs="test-parser">${icon('play_arrow')} Run Test</button>
                        ${locked ? '' : `<button type="button" class="sigma-btn-secondary" id="cs-parser-ai" data-cs="ai-parser">${icon('auto_awesome')} Suggest with AI</button>`}</div>
                    ${locked ? '' : '<p class="hd-muted">AI suggestions receive only a redacted copy of the test input.</p>'}
                </aside>
                <div class="sigma-modal-right-code">
                    <div class="sigma-code-toolbar"><span class="hd-code-label">${icon('code')} PATTERN</span>${locked ? '' : '<span class="hd-muted">Named groups: url, username, password</span>'}</div>
                    ${locked ? `<div class="sigma-modal-code-stack"><pre class="sigma-modal-code-pre dark-scroll" tabindex="0"><code>${highlightPattern(p.pattern)}</code></pre></div>`
                        : `<textarea name="pattern" class="hd-mono cs-pattern dark-scroll" required spellcheck="false" aria-label="Pattern">${esc(start.pattern)}</textarea><pre id="cs-pattern-view" class="sigma-modal-code-pre cs-pattern-view dark-scroll" aria-hidden="true"></pre>`}
                    <div class="hd-alert" hidden></div>
                    <div id="cs-test-result" class="cs-test-result dark-scroll"><p class="hd-muted">Test results appear here.</p></div>
                </div></form>`,
            footer: `${saved && !locked ? button('delete-parser', 'delete', 'Delete Parser', { id: p.id, cls: 'sigma-btn-danger' }) : ''}<button type="button" class="sigma-btn-secondary" data-cs="close-modal">Close</button>${locked ? '' : `<button type="submit" form="cs-parser-form" class="sigma-btn-primary">${icon('save')} Save Parser</button>`}`,
        });
        const form = $('cs-parser-form');
        form.csParser = locked ? p : null;
        window.MantisAIGate?.apply();
        if (locked) { form.onsubmit = e => e.preventDefault(); return; }
        const preview = () => { $('cs-pattern-view').innerHTML = highlightPattern(form.elements.pattern.value) || 'Highlighted preview'; };
        form.elements.pattern.oninput = preview;
        form.csPreview = preview;
        preview();
        submitForm(form, async f => {
            const { reparse: r } = await getJson('/parsers', 'POST', parserValues(f));
            say(`Parser saved.${r.files_reparsed ? ` ${plural(r.files_reparsed, 'queued file')} parsed, ${plural(r.creds_new, 'new record')}.` : ''}${r.excerpt_only ? ` ${plural(r.excerpt_only, 'file')} could only be read from the stored excerpt; import the original again for full results.` : ''}`);
            loadParsers();
        });
    }
    const parserValues = f => ({ name: f.name.value, stealer_family: f.stealer_family.value || 'Custom', mode: f.mode.value, pattern: f.pattern.value, description: f.description.value, sample_text: f.sample_text.value });
    function showMatches(matches, count) {
        $('cs-test-result').innerHTML = `<p class="hd-muted">${plural(count, 'match').replace('matchs', 'matches')}${count > matches.length ? `, first ${matches.length} shown` : ''}. Passwords are masked.</p>${matches.length ? table(['Domain', 'Account', 'Password'], matches.map(m => `<tr><td class="hd-mono cs-wrap">${esc(m.domain || m.url || '—')}</td><td class="hd-mono cs-wrap">${esc(m.username || m.email || '—')}</td><td class="hd-mono">${esc(m.password_plain)}</td></tr>`)) : ''}`;
    }
    async function runParser(btn, work) {
        const form = $('cs-parser-form');
        form.querySelector('.hd-alert').hidden = true;
        btn.disabled = true;
        $('cs-test-result').innerHTML = loading(btn.id === 'cs-parser-ai' ? 'Asking MANTIS AI...' : 'Running test...');
        try { await work(form); }
        catch (err) { if (form.isConnected) { $('cs-test-result').innerHTML = '<p class="hd-muted">No results.</p>'; modalError(form, err); } }
        finally { btn.disabled = false; }
    }
    const testParser = btn => runParser(btn, async form => {
        const spec = form.csParser || parserValues(form.elements);
        const out = await getJson('/parsers/test', 'POST', { ...spec, sample_text: form.elements.sample_text.value });
        if (form.isConnected) showMatches(out.matches, out.count);
    });
    const suggestParser = btn => runParser(btn, async form => {
        const f = form.elements;
        const out = await getJson('/parsers/ai-generate', 'POST', { sample_snippet: f.sample_text.value, hint_family: f.stealer_family.value });
        if (!form.isConnected) return;
        f.pattern.value = out.parser.pattern;
        f.mode.value = out.parser.mode;
        f.name.value ||= out.parser.name;
        f.stealer_family.value ||= out.parser.stealer_family;
        f.description.value ||= out.parser.explanation;
        form.csPreview();
        showMatches(out.test_matches, out.match_count);
        if (out.warning) { const box = form.querySelector('.hd-alert'); box.className = 'hd-alert warn'; box.textContent = out.warning; box.hidden = false; }
    });

    // ---------------------------------------------------------------- jobs
    const jobLabel = j => JOB_STATES[j.status] || (j.status === 'stopped' ? 'Cancelled' : j.status);
    const jobBadge = j => `${j.status === 'running' ? SPINNER : ''}${badge({ completed: 'valid', failed: 'critical', partial: 'medium', paused: 'medium' }[j.status] || 'status', jobLabel(j))}`;
    const progressOf = j => (typeof j.progress === 'number' ? Math.floor(j.progress * 100) : null);
    const jobResult = j => {
        if (j.status === 'running') return progressOf(j) === null ? [j.stage || 'In progress', j.stage_detail].filter(Boolean).join(': ') : `${j.stage || 'In progress'}, ${progressOf(j)}%`;
        if (['failed', 'skipped', 'cancelled'].includes(j.status) && j.error_msg) return j.error_msg;
        return `${plural(j.creds_found, 'record')}, ${num(j.creds_new)} new${j.unparsed_files ? `, ${plural(j.unparsed_files, 'unrecognized file')}` : ''}`;
    };
    async function loadJobs() {
        const current = latest('jobs');
        if (!$('cs-jobs').children.length) $('cs-jobs').innerHTML = loading('Loading jobs...');
        try {
            const data = await getJson(`/jobs?${new URLSearchParams({ limit: 200, status: $('cs-job-status').value, job_type: $('cs-job-type').value })}`);
            if (!current()) return;
            state.jobs = data.jobs;
            renderJobs();
            if (state.openJob) renderJobDetail();
            if (data.jobs.some(j => j.status === 'running')) poll();
        } catch (err) { if (current()) $('cs-jobs').innerHTML = failed(err, 'reload-jobs'); }
    }
    function renderJobs() {
        const q = $('cs-job-q').value.trim().toLowerCase();
        const rows = state.jobs.filter(j => `${JOB_TYPES[j.job_type] || j.job_type} ${j.source_label} ${jobResult(j)}`.toLowerCase().includes(q));
        const filtered = q || $('cs-job-status').value || $('cs-job-type').value;
        $('cs-jobs').innerHTML = rows.length ? table(['Job', 'Trigger', 'Status', 'Started', 'Duration', 'Result', ''], rows.map(j => `<tr class="cs-click" data-cs="job" data-id="${esc(j.id)}">
            <td><strong>${esc(JOB_TYPES[j.job_type] || j.job_type)}</strong><span class="hd-clip" title="${esc(j.source_label)}">${esc(j.source_label)}</span></td><td>${j.trigger === 'scheduled' ? 'Scheduled' : 'Manual'}</td>
            <td class="cs-nowrap">${jobBadge(j)}</td><td class="cs-nowrap">${esc(when(j.started_at))}</td><td class="cs-nowrap">${esc(j.finished_at || j.status === 'running' ? duration(j.started_at, j.finished_at) : '—')}</td>
            <td class="cs-wrap"><span class="cs-two">${esc(jobResult(j))}</span></td><td>${iconButton('job', 'arrow_forward', 'View details', j.id)}</td></tr>`))
            : filtered ? empty('search', 'No matching jobs', 'Change the search or filters.') : empty('checklist', 'No jobs yet', 'Imports and synchronizations are listed here.');
    }
    async function openJob(id) {
        state.openJob = id;
        if (!state.jobs.some(j => j.id === id)) {
            try { state.jobs = (await getJson('/jobs?limit=200')).jobs; } catch (err) { say(err.message, 'error'); return; }
        }
        renderJobDetail();
    }
    function renderJobDetail() {
        const j = state.jobs.find(x => x.id === state.openJob);
        if (!j) return;
        const running = j.status === 'running';
        const files = j.files_total > 1 ? `${num(j.files_processed)} of ${num(j.files_total)} files` : '';
        const progress = { percent: progressOf(j), label: j.stage || 'Working', detail: [j.current_file, j.stage_detail, files].filter(Boolean).join(' · '), meta: `Elapsed ${duration(j.started_at)}` };
        const body = `<div data-job-body>
            ${j.error_msg ? `<div class="hd-alert ${j.status === 'failed' ? 'error' : 'warn'}">${esc(j.error_msg)}</div>` : ''}
            ${facts([['Job ID', `<span class="hd-mono">${esc(j.id)}</span>`, true], ['Source', j.source_label], ['Trigger', j.trigger === 'scheduled' ? 'Scheduled' : 'Manual'], ['Started', when(j.started_at)], ['Finished', when(j.finished_at)], ['Records found', num(j.creds_found)], ['New records', num(j.creds_new)], ['Unrecognized files', num(j.unparsed_files)], ['Files skipped', j.files_skipped ? num(j.files_skipped) : ''], ['Messages remaining', j.messages_remaining ? num(j.messages_remaining) : '']])}
            <details ${$('cs-job-log')?.closest('details').open ? 'open' : ''}><summary>Execution log</summary><pre id="cs-job-log" class="cs-log dark-scroll">${esc(j.log_lines.join('\n'))}</pre></details></div>`;
        const existing = $('cs-modal').querySelector('[data-job]');
        if (existing) {
            existing.querySelector('[data-job-body]').outerHTML = body;
            $('cs-modal').querySelector('.cs-job-state').innerHTML = jobBadge(j);
        } else {
            openModal({ title: JOB_TYPES[j.job_type] || j.job_type, tag: `<span class="cs-job-state">${jobBadge(j)}</span>`, body: `<div data-job><div data-job-progress></div>${body}</div>` });
        }
        const bar = $('cs-modal').querySelector('[data-job-progress]');
        if (running) MantisUtils.showProgress(bar, progress);
        else bar.replaceChildren();
    }

    // One timer, alive only while work is running and its tab is on screen.
    let pollTimer = null;
    function poll() {
        clearTimeout(pollTimer);
        pollTimer = setTimeout(() => {
            if (!pane.getClientRects().length || document.hidden) return poll();
            if (state.tab === 'jobs') loadJobs();
            else if (state.tab === 'sources' && !$('cs-schedule').contains(document.activeElement)) loadSources();
            else if (state.tab === 'sources') poll();
        }, 2500);
    }

    const LOADERS = {
        overview: loadOverview,
        explorer: () => { loadFacets(); return loadRecords(); },
        watchlist: loadWatchlist, sources: loadSources, parsers: loadParsers, jobs: loadJobs,
    };

    // ---------------------------------------------------------------- actions
    const byId = (list, id) => list.find(x => String(x.id) === String(id));
    /** Confirms, calls the API, reports, and reloads. */
    async function remove(title, message, confirmText, path, done, reload) {
        if (!await confirmAction(title, message, confirmText)) return;
        try { await api(path, 'DELETE'); await closeModal(true); say(done); reload(); } catch (err) { say(err.message, 'error'); closeModal(true); }
    }
    async function start(path, message) {
        try { await api(path, 'POST'); say(message); } catch (err) { say(err.message, 'error'); }
        loadSources();
    }
    const ACTIONS = {
        'close-modal': () => closeModal(),
        'reload-overview': loadOverview, 'reload-records': () => { loadFacets(); loadRecords(); }, 'reload-watchlist': loadWatchlist, 'reload-sources': loadSources, 'reload-parsers': loadParsers, 'reload-jobs': loadJobs,
        'go-sources': () => showTab('sources'), 'go-watchlist': () => showTab('watchlist'), 'go-explorer': () => { resetFilters(); showTab('explorer'); },
        'go-queue': () => { $('cs-queue-panel').open = true; showTab('parsers'); },
        'more-filters': el => { const box = $('cs-more-filters'); box.hidden = !box.hidden; el.setAttribute('aria-expanded', String(!box.hidden)); },
        'reset-filters': resetFilters,
        record: (_, id) => openRecord(id), reveal,
        'add-case': addRedactedToCase,
        'kb-family': (_, family) => { closeModal(true); window.KnowledgeBase?.pivot('malware-tools', family); },
        'ioc-domain': (_, domain) => { closeModal(true); document.querySelector('.nav-item[data-tab="ioc-search"]')?.click(); const inp = $('ioc-input'); if (inp) { inp.value = domain; inp.dispatchEvent(new Event('input', { bubbles: true })); inp.focus(); } },
        'retention-preview': async () => {
            const days = Number($('cs-settings')?.elements?.retention_days?.value || 0);
            const note = $('cs-retention-note');
            if (!days) { if (note) note.textContent = 'Retention is disabled (0 days). Enter a positive number of days to preview.'; return; }
            try {
                const res = await getJson(`/retention/preview?days=${encodeURIComponent(days)}`);
                if (note) note.textContent = `Dry run: ${plural(res.affected_count, 'record')} older than ${days} days (before ${res.cutoff.slice(0, 10)}) would be deleted. Case Manager evidence is not affected.`;
            } catch (err) { say(err.message, 'error'); }
        },
        'retention-run': async () => {
            const days = Number($('cs-settings')?.elements?.retention_days?.value || 0);
            if (!days) { say('Set retention days > 0 before running cleanup.', 'error'); return; }
            try {
                const preview = await getJson(`/retention/preview?days=${encodeURIComponent(days)}`);
                if (!await confirmAction('Run retention cleanup', `Permanently delete ${plural(preview.affected_count, 'credential record')} older than ${days} days? Case Manager evidence is preserved. This cannot be undone.`, 'Delete Expired Records')) return;
                const done = await getJson('/retention/cleanup', 'POST', { retention_days: days, confirm: true });
                say(`Retention cleanup removed ${plural(done.deleted_count, 'expired record')}.`);
            } catch (err) { say(err.message, 'error'); }
        },
        export: () => exportCsv(false),
        'export-plain': el => { el.closest('details').open = false; exportCsv(true); },
        'delete-by-source': el => { el.closest('details').open = false; openDeleteBySource(); },
        'delete-record': (_, id) => remove('Delete record', 'Permanently delete this exposure record? This cannot be undone.', 'Delete', `/credentials/${id}`, 'Record deleted.', loadRecords),
        'add-asset': openAddAsset,
        'asset-hits': (_, id) => { resetFilters(); filterForm.elements.q.value = byId(state.watchlist, id).value; filterForm.elements.watchlist_only.checked = true; $('cs-more-filters').hidden = false; applyFilters(); showTab('explorer'); },
        'delete-asset': (_, id) => { const w = byId(state.watchlist, id); remove('Stop monitoring', `Stop monitoring ${w.value}? Exposure records are kept.`, 'Stop Monitoring', `/watchlist/${id}`, `${w.value} is no longer monitored.`, loadWatchlist); },
        'choose-files': () => $('cs-files').click(), 'clear-files': () => stageFiles([]), import: importFiles, 'cancel-import': cancelImport,
        'add-source': openAddSource, browse,
        'scan-local': (_, id) => start(`/sources/local/${id}/scan`, 'Scan started. See Jobs for progress.'),
        'sync-tg': (_, id) => start(`/sources/telegram/${id}/sync`, 'Synchronization started. See Jobs for progress.'),
        'stop-tg': (_, id) => start(`/sources/telegram/${id}/stop`, 'Stopping after the current step.'),
        'sync-all': () => start('/sync-all', 'Synchronization started. See Jobs for progress.'),
        'delete-local': (_, id) => remove('Remove source', 'Remove this entry? Files on disk and imported records are kept.', 'Remove', `/sources/local/${id}`, 'Source removed.', loadSources),
        'delete-tg': (_, id) => remove('Remove source', 'Remove this channel? Imported records are kept.', 'Remove', `/sources/telegram/${id}`, 'Source removed.', loadSources),
        'new-parser': () => openParser(), parser: (_, id) => openParser(byId(state.parsers, id)),
        'parser-from-queue': (_, id) => openParser({ sample_text: byId(state.queue, id).sample_snippet }),
        'delete-parser': (_, id) => remove('Delete parser', `Delete ${byId(state.parsers, id).name}? Imported records are kept.`, 'Delete', `/parsers/${id}`, 'Parser deleted.', loadParsers),
        'test-parser': testParser, 'ai-parser': suggestParser,
        dismiss: (_, id) => remove('Dismiss file', 'Remove this file from the queue without parsing it?', 'Dismiss', `/unparsed/${id}`, 'File dismissed.', loadParsers),
        'dismiss-all': () => remove('Dismiss all', `Remove ${plural(state.queue.length, 'file')} from the queue without parsing?`, 'Dismiss All', '/unparsed', 'Queue cleared.', loadParsers),
        job: (_, id) => openJob(id),
        'clear-jobs': () => remove('Clear logs', 'Delete the history of all finished jobs? Running jobs and imported records are kept.', 'Clear Logs', '/jobs', 'Job history cleared.', loadJobs),
    };
    pane.addEventListener('click', e => {
        const tab = e.target.closest('[data-cs-tab], [data-cs-tab-link]');
        if (tab) { say(''); showTab(tab.dataset.csTab || tab.dataset.csTabLink); return; }
        const el = e.target.closest('[data-cs]');
        if (el) { if (!el.disabled) ACTIONS[el.dataset.cs](el, el.dataset.id); return; }
        if (e.target === $('cs-modal')) closeModal();
    });
    pane.addEventListener('change', e => {
        if (e.target.id === 'cs-files') stageFiles(e.target.files);
        else if (e.target.id === 'cs-import-parser') state.importParser = e.target.value;
        else if (e.target.id === 'cs-wl-type') renderWatchlist();
        else if (e.target.id === 'cs-pr-type') renderParsers();
        else if (['cs-job-status', 'cs-job-type'].includes(e.target.id)) loadJobs();
    });
    $('cs-wl-q').oninput = renderWatchlist;
    $('cs-pr-q').oninput = renderParsers;
    $('cs-job-q').oninput = renderJobs;
    for (const type of ['dragover', 'dragleave', 'drop']) {
        pane.addEventListener(type, e => {
            const zone = e.target.closest?.('#cs-drop');
            if (!zone) return;
            e.preventDefault();
            zone.classList.toggle('dragover', type === 'dragover');
            if (type === 'drop' && !state.upload) stageFiles(e.dataTransfer.files);
        });
    }
    $('cs-modal').addEventListener('keydown', e => {
        if (e.key === 'Escape') { e.preventDefault(); closeModal(); return; }
        if (e.key !== 'Tab') return;
        const items = [...$('cs-modal').querySelectorAll('button:not([disabled]),input,select,textarea,summary,[tabindex="0"]')].filter(x => x.offsetParent);
        if (e.shiftKey && document.activeElement === items[0]) { e.preventDefault(); items.at(-1).focus(); }
        else if (!e.shiftKey && document.activeElement === items.at(-1)) { e.preventDefault(); items[0].focus(); }
    });

    window.openCredentialStealer = () => LOADERS[state.tab]();
    /** Opens one record from another module. The access rules of this module apply. */
    window.openStealerRecord = id => { document.querySelector('.nav-item[data-tab="credential-stealer"]')?.click(); openRecord(Number(id)); };
})();

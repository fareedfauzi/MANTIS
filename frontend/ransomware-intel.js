// Ransomware Intelligence: seven tabs over one consolidated set of claims (backend/ransomware_intel.py).
(function () {
    const { escapeHtml: esc, icon, badge, formatDate, safeUrl, copyText, openModal, stateHtml, getJson, menuHtml, country: countryHtml, countryOption, COUNTRY_SELECT, rankList: rank, shareText: share } = window.MantisUtils;
    const $ = id => document.getElementById(id);
    const number = value => value === null || value === undefined ? '–' : Number(value).toLocaleString();
    const plural = (n, one, many = `${one}s`) => `${number(n)} ${Number(n) === 1 ? one : many}`;
    const TABS = {
        'ransom-overview': ['Overview', 'grid_view', 'overview'], 'ransom-victims': ['Recent Victims', 'domain', 'victims'], 'ransom-groups': ['Ransomware Groups', 'groups', 'groups'],
        'ransom-trends': ['Activity & Trends', 'monitoring', 'trends'], 'ransom-regions': ['Regions & Countries', 'public', 'regions'],
        'ransom-notes': ['Ransom Notes', 'description', 'ransom-notes'], 'ransom-crypto': ['Crypto Wallets', 'account_balance_wallet', 'crypto'],
    };
    const RANGES = { 7: 'Last 7 days', 30: 'Last 30 days', 90: 'Last 90 days', 365: 'Last year' };
    const NO_RANGE = ['ransom-notes', 'ransom-crypto'];
    const STATUS = { ok: ['Up to date', 'valid'], snapshot: ['Saved data', 'medium'], partial: ['Partly loaded', 'medium'], error: ['Failed', 'critical'], not_configured: ['Not set up', 'neutral'] };
    const DEFAULT_SORT = { 'ransom-victims': 'date_desc', 'ransom-groups': 'recent_desc', 'ransom-trends': 'current_desc', 'ransom-notes': 'date_desc', 'ransom-crypto': 'last_desc' };
    const DEFAULT_SIZE = { 'ransom-trends': 15 };
    const COINS = ['bitcoin', 'ethereum', 'monero', 'litecoin', 'dogecoin', 'dash', 'zcash', 'bitcoin-cash'];
    const fresh = tab => ({ filters: {}, sort: DEFAULT_SORT[tab] || '', page: 1, size: DEFAULT_SIZE[tab] || 25 });
    const state = { tab: 'ransom-overview', days: 30, request: 0, timer: 0, data: null, views: Object.fromEntries(Object.keys(TABS).map(t => [t, fresh(t)])), unit: '', regionSearch: '', regionSort: 'count' };
    const view = () => state.views[state.tab];

    // ---- Small pieces ----
    const muted = text => `<span class="hd-muted">${esc(text)}</span>`;
    const day = value => value ? formatDate(String(value).slice(0, 10)) : '';
    const stamp = value => value ? formatDate(value) : '';
    const country = r => r.country ? countryHtml(r.country, r.country_code) : muted('Unknown');
    const link = (url, text) => safeUrl(url) ? `<a class="tgm-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(text)} ${icon('open_in_new')}</a>` : esc(text);
    const groupLink = (key, name) => `<button type="button" class="ti-linkbtn" data-ri-group="${esc(key)}">${esc(name)}</button>`;
    const button = (label, glyph, attrs, kind = 'secondary') => `<button type="button" class="sigma-btn-${kind} hd-small" ${attrs}>${glyph ? icon(glyph) : ''} ${esc(label)}</button>`;
    const menuItem = (label, glyph, attrs) => `<button type="button" ${attrs}>${icon(glyph)} ${esc(label)}</button>`;
    const kpi = (label, value, note, tab = '', title = '') => {
        const inner = `<span class="info"><h4>${esc(label)}</h4><p class="number">${value}</p><small>${esc(note)}</small></span>`, tip = title ? ` title="${esc(title)}"` : '';
        return tab ? `<button type="button" class="sigma-stat-card" data-ri-tab="${tab}"${tip}>${inner}</button>` : `<div class="sigma-stat-card"${tip}>${inner}</div>`;
    };
    const kpis = cards => `<div class="sigma-stats-grid ti-kpis ri-kpis" style="--ri-cards:${cards.length}">${cards.join('')}</div>`;
    const panel = (title, body, { tab = '', all = 'View All', note = '', cls = '' } = {}) => `<section class="sigma-panel ti-panel ${cls}"><div class="ti-panel-head"><h4>${esc(title)}</h4>${tab ? `<button type="button" class="ti-all" data-ri-tab="${tab}">${esc(all)} ${icon('chevron_right')}</button>` : ''}</div>${note ? `<p class="hd-muted ri-note">${esc(note)}</p>` : ''}${body}</section>`;
    const chartBox = (id, cls = '') => `<div class="dc-chart ${cls}" id="${id}"></div>`;
    const period = p => p ? `${day(p.start) || 'the first record'} to ${day(p.end)}` : '';
    const change = (n, percent) => `<span class="${n > 0 ? 'ri-up' : 'ri-down'}">${n > 0 ? '+' : ''}${number(n)}${percent === undefined ? '' : percent === null ? '' : ` (${n > 0 ? '+' : ''}${percent}%)`}</span>`;
    const CLAIM = 'Victims are named by the ransomware groups themselves. They are claims, not verified incidents.';

    const countryName = c => countryHtml(c.name, c.country_code);
    const none = text => `<p class="hd-muted ri-none">${esc(text)}</p>`;

    /** Daily values as days, weeks or 30-day blocks, counted from the first day of the period. */
    function buckets(start, values, unit) {
        const size = { day: 1, week: 7, month: 30 }[unit], labels = [], sums = [], first = new Date(`${start}T00:00:00Z`);
        for (let i = 0; i < values.length; i += size) {
            labels.push(new Date(first.getTime() + i * 86400000).toISOString().slice(0, 10));
            sums.push(values.slice(i, i + size).reduce((a, b) => a + b, 0));
        }
        return { labels, sums };
    }
    const autoUnit = days => days <= 31 ? 'day' : days <= 120 ? 'week' : 'month';
    const UNIT = { day: 'day', week: '7 days', month: '30 days' };

    // ---- Page ----
    function build() {
        const pane = $('ransomware-monitor-pane');
        if (pane.dataset.ready) return;
        pane.dataset.ready = '1';
        pane.innerHTML = `<header class="page-header"><div class="page-header-main"><div class="page-header-title-row">${icon('dangerous', 'page-header-icon')}<h1 class="page-header-title">Ransomware Intelligence</h1></div>
                <p class="page-header-description">Victims claimed by ransomware groups, the groups behind them, and their notes and wallets.</p></div>
                <div class="page-header-actions"><select id="ri-range" class="sigma-filter-select" aria-label="Time range">${Object.entries(RANGES).map(([v, t]) => `<option value="${v}">${t}</option>`).join('')}</select>
                    <button type="button" id="ri-refresh" class="sigma-btn-secondary">${icon('refresh')} Refresh</button></div></header>
            <div class="sigma-header-nav ti-nav"><div class="mantis-tabs sigma-nav-tabs">${Object.entries(TABS).map(([id, [label, glyph]]) => `<button type="button" class="sigma-nav-tab" data-ri-tab="${id}">${icon(glyph)} <span>${esc(label)}</span></button>`).join('')}</div>
                <button type="button" id="ri-health" class="ti-health" aria-expanded="false" aria-controls="ri-sources" hidden></button></div>
            <div class="sigma-content-area"><div id="ri-sources" class="sigma-panel ri-sources" hidden></div><div id="ri-toolbar"></div><div id="ri-content"></div>
                <div id="ri-pager" class="sigma-pagination-bar tgm-pager" style="display: none;"><span class="sigma-pagination-info"></span><label class="ri-size">Rows <select id="ri-size" class="sigma-filter-select">${[15, 20, 25, 50, 100].map(n => `<option>${n}</option>`).join('')}</select></label><div class="sigma-pagination-controls"></div></div></div>`;
        $('ri-range').value = String(state.days);
        $('ri-range').addEventListener('change', event => { state.days = Number(event.target.value); state.unit = ''; Object.values(state.views).forEach(v => { v.page = 1; }); load(); });
        $('ri-refresh').addEventListener('click', () => load(true));
        $('ri-health').addEventListener('click', () => { const box = $('ri-sources'); box.hidden = !box.hidden; $('ri-health').setAttribute('aria-expanded', String(!box.hidden)); });
        $('ri-size').addEventListener('change', event => { view().size = Number(event.target.value); view().page = 1; load(); });
        pane.addEventListener('click', onClick);
        pane.addEventListener('change', onChange);
        pane.addEventListener('input', event => {
            const field = event.target.dataset.riFilter;
            if (event.target.id === 'ri-region-search') { state.regionSearch = event.target.value; return countryRanking(); }
            if (field !== 'q') return;
            clearTimeout(state.timer);
            state.timer = setTimeout(() => setFilter('q', event.target.value.trim()), 350);
        });
    }
    function onChange(event) {
        const field = event.target.dataset.riFilter;
        if (field && field !== 'q') return setFilter(field, event.target.value);
        if (event.target.id === 'ri-region-sort') { state.regionSort = event.target.value; countryRanking(); }
    }
    function setFilter(field, value) {
        const v = view();
        if (value) v.filters[field] = value; else delete v.filters[field];
        v.page = 1;
        load();
    }

    /** Clicks on the page and in the dialogs. */
    async function onClick(event) {
        const el = event.target.closest('button, a');
        if (!el || el.tagName === 'A') return;
        const d = el.dataset;
        if (d.riClear !== undefined) { state.views[state.tab] = { ...view(), filters: {}, page: 1 }; toolbar(); return load(); }
        if (d.riVictims) return open('ransom-victims', JSON.parse(d.riVictims));
        if (d.riTab) return open(d.riTab, null);
        if (d.riCase !== undefined) return window.CaseTools.addToCase({ items: [window.CaseTools.evidenceItem(toCase())], open: 'evidence' });
        if (d.riGroup) return dossier(d.riGroup);
        if (d.riVictim) return inspectVictim(d.riVictim);
        if (d.riNote) return inspectNote(d.riNote);
        if (d.riWallet) return inspectWallet(d.riWallet);
        if (d.riSort) { const v = view(), [name, dir] = splitSort(v.sort); v.sort = `${d.riSort}_${name === d.riSort ? (dir === 'desc' ? 'asc' : 'desc') : d.riFirst}`; v.page = 1; return load(); }
        if (d.riUnit) { state.unit = d.riUnit; return renderTrendChart(); }
        if (d.riMap !== undefined) return createMapChart(el);
        if (d.riCountry !== undefined) return select({ country: d.riCountry });
        if (d.riRegion !== undefined) return select({ region: d.riRegion });
        if (d.riCopy !== undefined) return window.showNotification?.(await copyText(d.riCopy) ? 'Copied' : 'The text could not be copied', 'info');
        if (d.riAdd !== undefined) return noteForm();
        if (d.riEdit) return noteForm(d.riEdit);
        if (d.riDelete) return deleteNote(d.riDelete, d.riName);
        if (d.riDownload) return download(d.riDownload);
        if (d.riExport) return exportCurrentTable(d.riExport);
        if (d.riCve) { document.querySelector('.mantis-modal')?.mantisClose(true); document.querySelector('.nav-item[data-tab="poc-index"]')?.click(); return window.openPocIndexPane?.(d.riCve); }
        if (d.riCtiArticle) { document.querySelector('.mantis-modal')?.mantisClose(true); return window.ctiOpenArticle?.(d.riCtiArticle); }
        if (d.riCtiSearch) { document.querySelector('.mantis-modal')?.mantisClose(true); const inp = $('ca-search'); if (inp) inp.value = d.riCtiSearch; document.querySelector('[data-tab="cti"]')?.click(); return window.ctiSetView?.('articles'); }
        if (d.riKbSection) { document.querySelector('.mantis-modal')?.mantisClose(true); return window.KnowledgeBase?.pivot(d.riKbSection, d.riKbQuery || ''); }
        if (d.riIoc) { document.querySelector('.mantis-modal')?.mantisClose(true); document.querySelector('.nav-item[data-tab="ioc-search"]')?.click(); const inp = $('ioc-input'); if (inp) { inp.value = d.riIoc; inp.dispatchEvent(new Event('input', { bubbles: true })); inp.focus(); } return; }
        if (d.riKeys !== undefined) { document.querySelector('.mantis-modal')?.mantisClose(true); return window.openSettingsSection?.('api'); }
    }
    const csvCell = v => { const s = String(v ?? ''); return `"${(/^[=+\-@\t\r]/.test(s) ? `'${s}` : s).replaceAll('"', '""')}"`; };
    function exportCurrentTable(format) {
        const d = state.data;
        if (!d) return;
        let rows = [], headers = [], filename = 'ransomware-intel';
        if (state.tab === 'ransom-victims' && Array.isArray(d.victims)) {
            filename = 'ransomware-victims';
            headers = ['victim', 'group', 'domain', 'country', 'sector', 'reported_at', 'sources', 'status_note'];
            rows = d.victims.map(v => ({ victim: v.name || '', group: v.group || '', domain: v.domain || '', country: v.country || '', sector: v.sector || '', reported_at: v.reported_at || '', sources: (v.sources || []).join('; '), status_note: CLAIM }));
        } else if (state.tab === 'ransom-groups' && Array.isArray(d.groups)) {
            filename = 'ransomware-groups';
            headers = ['group', 'aliases', 'status', 'total_reported_victims', 'recent_victims', 'last_activity', 'sources', 'status_note'];
            rows = d.groups.map(g => ({ group: g.name || '', aliases: (g.aliases || []).join('; '), status: g.status || '', total_reported_victims: g.total ?? '', recent_victims: g.recent ?? '', last_activity: g.last_activity || '', sources: (g.sources || []).join('; '), status_note: CLAIM }));
        } else return;
        if (!rows.length) { window.showNotification?.('No records to export.', 'warning'); return; }
        const content = format === 'json'
            ? JSON.stringify({ exported_at: new Date().toISOString(), notice: CLAIM, records: rows }, null, 2)
            : [headers.join(','), ...rows.map(r => headers.map(h => csvCell(r[h])).join(','))].join('\n');
        const a = Object.assign(document.createElement('a'), { href: URL.createObjectURL(new Blob([content], { type: format === 'json' ? 'application/json;charset=utf-8' : 'text/csv;charset=utf-8' })), download: `${filename}.${format}` });
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    }
    const splitSort = sort => { const i = sort.lastIndexOf('_'); return [sort.slice(0, i), sort.slice(i + 1)]; };
    function dialog(options) {
        const modal = openModal(options);
        modal.classList.add('mantis-modal-wide');
        modal.addEventListener('click', onClick);
        return modal;
    }

    /** Opens a tab. `filters` null keeps what was chosen there before. */
    function open(tab, filters) {
        document.querySelector('.mantis-modal')?.mantisClose(true);
        build();
        if (filters) state.views[tab] = { ...fresh(tab), filters };
        const changed = state.tab !== tab;
        state.tab = tab;
        const pane = $('ransomware-monitor-pane');
        if (pane.style.display === 'none') return document.querySelector(`.nav-item[data-tab="${tab}"]`)?.click();
        if (changed) { state.data = null; $('ri-content').innerHTML = ''; pane.scrollTo?.({ top: 0 }); }
        toolbar();
        load();
    }

    // ---- Loading ----
    const key = () => $('rwlive-key')?.value?.trim() || localStorage.getItem('ioc_rwlive_key') || '';
    const post = (path, body) => getJson(`/api/ransomware-monitor/${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ rwlive_key: key(), days: state.days, ...body }) });
    async function load(force = false) {
        const tab = state.tab, v = view(), box = $('ri-content'), request = ++state.request;
        clearTimeout(state.timer);
        document.querySelectorAll('#ransomware-monitor-pane .ti-nav .sigma-nav-tab').forEach(b => { const on = b.dataset.riTab === tab; b.classList.toggle('active', on); b.setAttribute('aria-pressed', String(on)); });
        window.dispatchEvent(new Event('mantis:subtab'));
        const dated = tab === 'ransom-victims' && (v.filters.date_from || v.filters.date_to);
        $('ri-range').hidden = NO_RANGE.includes(tab);
        $('ri-range').disabled = !!dated;
        $('ri-range').title = dated ? 'The dates chosen in the filters are used' : 'Time range';
        $('ri-refresh').disabled = true;
        if (force) $('ri-refresh').innerHTML = `${icon('progress_activity', 'mantis-spin')} Updating`;
        if (!state.data) { $('ri-pager').style.display = 'none'; box.innerHTML = stateHtml('loading', 'Loading ransomware intelligence', 'The first load can take up to a minute.'); } else box.setAttribute('aria-busy', 'true');
        try {
            const data = await post(TABS[tab][2], { ...v.filters, sort: v.sort, page: v.page, page_size: v.size, force_refresh: force });
            if (request !== state.request) return;
            state.data = data;
            health(data);
            if (data.pagination) v.page = data.pagination.page;
            RENDER[tab](data);
            pager(data);
        } catch (error) {
            if (request !== state.request) return;
            state.data = null;
            $('ri-pager').style.display = 'none';
            box.innerHTML = stateHtml('error', 'Ransomware intelligence could not be loaded', error.message);
        } finally {
            if (request === state.request) { box.removeAttribute('aria-busy'); $('ri-refresh').disabled = false; $('ri-refresh').innerHTML = `${icon('refresh')} Refresh`; }
        }
    }
    function health(data) {
        const bad = data.sources.filter(s => s.status !== 'ok');
        $('ri-health').hidden = false;
        $('ri-health').innerHTML = `${icon(bad.length ? 'error' : 'check_circle', bad.length ? 'ti-warn' : 'ti-ok')} ${bad.length ? `${plural(bad.length, 'source')} need${bad.length === 1 ? 's' : ''} attention` : `${plural(data.sources.length, 'source')} up to date`} ${icon('keyboard_arrow_down')}`;
        $('ri-sources').innerHTML = data.sources.map(s => `<div class="ri-source"><strong>${esc(s.provider)}</strong>${badge(STATUS[s.status]?.[1] || 'neutral', STATUS[s.status]?.[0] || s.status)}${s.fetched_at || s.records ? `<span>${plural(s.records, s.unit.replace(/s$/, ''), s.unit)}</span>
            <span>${s.fetched_at ? `Synchronized ${esc(stamp(s.fetched_at))}` : 'Stored in MANTIS'}</span>` : ''}${s.restricted ? `<span>${s.access === 'shared' ? 'Uses the key that your administrator shares' : 'Uses your API key'}. Commercial source: not sent to AI services.</span>` : ''}${s.message ? `<span>${esc(s.message)}</span>` : ''}${s.missing_key || s.auth_error ? button('API Settings', 'settings', 'data-ri-keys') : ''}</div>`).join('');
    }
    function pager(data) {
        const p = data.pagination, bar = $('ri-pager');
        if (!p) { bar.style.display = 'none'; return; }
        window.renderPager(bar, { page: p.page, pageSize: p.page_size, total: p.total, noun: { 'ransom-victims': 'victims', 'ransom-notes': 'notes', 'ransom-crypto': 'wallets' }[state.tab] || 'groups', onGo: page => { view().page = page; load(); $('ri-content').scrollIntoView({ block: 'start' }); } });
        $('ri-size').value = String(view().size);
    }

    // ---- Filters ----
    const option = (value, label, chosen, html = esc) => `<option value="${esc(value)}" ${String(value) === String(chosen || '') ? 'selected' : ''}>${html(label)}</option>`;
    const pick = (field, label, all, rows) => `<select class="sigma-filter-select${field === 'country' ? ' country-select' : ''}" data-ri-filter="${field}" aria-label="${esc(label)}">${field === 'country' ? COUNTRY_SELECT : ''}${option('', all, view().filters[field])}${rows.map(r => option(r.value, r.count === undefined ? r.label : `${r.label} (${number(r.count)})`, view().filters[field], field === 'country' ? countryOption : esc)).join('')}</select>`;
    const search = (placeholder) => `<div class="sigma-search-wrap">${icon('search')}<input type="text" class="sigma-search-input" data-ri-filter="q" placeholder="${esc(placeholder)}" aria-label="${esc(placeholder)}" value="${esc(view().filters.q || '')}"></div>`;
    const plain = values => values.map(v => ({ value: v, label: v }));
    const clear = () => Object.keys(view().filters).length ? button('Clear filters', 'close', 'data-ri-clear') : '';
    const HINTS = { 'ransom-victims': 'Search victim, website, group or country', 'ransom-groups': 'Search ransomware group or alias...', 'ransom-notes': 'Search ransom notes, filenames, groups or content...', 'ransom-crypto': 'Search wallet address, currency or ransomware group...' };
    function toolbar(facets) {
        const box = $('ri-toolbar'), f = view().filters;
        if (!HINTS[state.tab]) { box.innerHTML = ''; return; }
        const typing = box.contains(document.activeElement) && document.activeElement.dataset.riFilter === 'q', opened = box.querySelector('details[open]');
        let controls = '';
        if (state.tab === 'ransom-victims' && facets) {
            const places = facets.countries.filter(c => !f.region || c.region === f.region), more = ['sector', 'source', 'evidence', 'date_from', 'date_to'].filter(k => f[k]).length;
            controls = `${pick('group', 'Ransomware group', 'All groups', keep(facets.groups, f.group))}${pick('region', 'Region', 'All regions', plain(facets.regions))}${pick('country', 'Country', 'All countries', keep(places, f.country))}
                <details class="mantis-multi" ${opened ? 'open' : ''}><summary class="sigma-filter-select"><span>${more ? `More Filters (${more})` : 'More Filters'}</span>${icon('keyboard_arrow_down')}</summary><div class="mantis-multi-panel ti-filter-panel">
                    <label>Sector${pick('sector', 'Sector', 'All sectors', plain(facets.sectors))}</label>
                    <label>Source${pick('source', 'Source', 'All sources', [...plain(['RansomLook', 'Ransomware.live']), { value: 'both', label: 'Reported by both' }])}</label>
                    <label>Evidence${pick('evidence', 'Evidence', 'With or without evidence', [{ value: 'yes', label: 'With evidence' }, { value: 'no', label: 'Without evidence' }])}</label>
                    <label>Reported from<input type="date" class="hd-input" data-ri-filter="date_from" value="${esc(f.date_from || '')}"></label><label>Reported until<input type="date" class="hd-input" data-ri-filter="date_to" value="${esc(f.date_to || '')}"></label>
                    <p class="hd-muted">Dates chosen here replace the time range.</p></div></details>`;
        } else if (state.tab === 'ransom-groups') controls = `${pick('status', 'Status', 'All statuses', plain(['Active', 'Quiet', 'Inactive', 'Unknown']))}${pick('source', 'Intelligence source', 'All sources', plain(['RansomLook', 'Ransomware.live']))}`;
        else if (state.tab === 'ransom-notes' && facets) controls = `${pick('group', 'Ransomware group', 'All groups', keep(facets.groups, f.group))}${pick('source', 'Source', 'All sources', plain(facets.sources))}`;
        else if (state.tab === 'ransom-crypto' && facets) controls = `${pick('currency', 'Cryptocurrency', 'All currencies', facets.currencies)}${pick('group', 'Ransomware group', 'All groups', keep(facets.groups, f.group))}${pick('source', 'Source', 'All sources', plain(facets.sources))}`;
        const text = typing ? document.activeElement.value : null;
        const exportBtns = (state.tab === 'ransom-victims' || state.tab === 'ransom-groups') ? `${button('Export CSV', 'download', 'data-ri-export="csv"')}${button('Export JSON', 'download', 'data-ri-export="json"')}` : '';
        box.innerHTML = `<div class="tgm-toolbar">${search(HINTS[state.tab])}${controls}${clear()}${exportBtns}${state.tab === 'ransom-notes' ? `<button type="button" class="sigma-btn-primary" data-ri-add>${icon('add')} Add Ransom Note</button>` : ''}</div>`;
        if (typing) { const input = box.querySelector('[data-ri-filter="q"]'); input.value = text; input.focus(); input.setSelectionRange(text.length, text.length); }
    }
    /** A chosen value stays in the list when the current period has no record of it. */
    const keep = (rows, chosen) => !chosen || rows.some(r => r.value === chosen) ? rows : [{ value: chosen, label: chosen }, ...rows];

    // ---- Tables ----
    function head(columns) {
        const [current, dir] = splitSort(view().sort || '_');
        return `<thead><tr>${columns.map(([label, sort, cls = '', first = 'desc']) => sort ? `<th class="${cls}" aria-sort="${current === sort ? (dir === 'desc' ? 'descending' : 'ascending') : 'none'}"><button type="button" class="ri-sort ${current === sort ? 'active' : ''}" data-ri-sort="${sort}" data-ri-first="${first}">${esc(label)}${icon(current === sort && dir === 'asc' ? 'arrow_upward' : 'arrow_downward')}</button></th>` : `<th class="${cls}">${esc(label)}</th>`).join('')}</tr></thead>`;
    }
    const table = (columns, rows, cls = '') => `<div class="hd-table-wrap"><table class="hd-table ri-table ${cls}">${head(columns)}<tbody>${rows.join('')}</tbody></table></div>`;
    const actions = (main, items = '') => `<td><div class="sgm-row-actions">${main}${items ? menuHtml(items) : ''}</div></td>`;
    const nothing = noun => stateHtml('search', `No ${noun} match`, Object.keys(view().filters).length ? 'Change or clear the filters.' : 'The sources returned no records for this view.');
    const evidence = list => list.length ? `<span title="${esc(list.join(', '))}">${esc(list[0])}${list.length > 1 ? ` +${list.length - 1}` : ''}</span>` : muted('None');

    // ---- Tabs ----
    function geoNotice(c, data) {
        const missing = data.sources.find(s => s.provider === 'Ransomware.live')?.missing_key;
        return `<p class="hd-muted ri-note">Country is known for ${number(c.country)} of ${number(c.total)} claims (${share(c.country, c.total)}) and sector for ${number(c.sector)} (${share(c.sector, c.total)}). RansomLook does not publish either.${missing ? ` ${button('Add a Ransomware.live key', 'settings', 'data-ri-keys')}` : ''}</p>`;
    }
    const victimRow = v => `<button type="button" class="ti-row" data-ri-victim="${esc(v.id)}"><span class="ti-row-main"><strong>${esc(v.name)}</strong><small>${[esc(v.group || ''), countryHtml(v.country, v.country_code), esc(v.sector || '')].filter(Boolean).join(', ')}</small></span><span class="ti-row-side hd-muted">${esc(day(v.reported_at))}</span></button>`;

    function overview(d) {
        const m = d.metrics, c = d.coverage, diff = m.victims - m.previous_victims;
        $('ri-content').innerHTML = `${kpis([
            kpi('Reported victims', number(m.victims), m.previous_victims ? `${diff >= 0 ? '+' : ''}${number(diff)} against the previous ${d.period.days} days` : 'No earlier data', 'ransom-victims', CLAIM),
            kpi('Groups with claims', number(m.groups), `${plural(m.new_groups, 'group')} seen for the first time`, 'ransom-groups'),
            kpi('Affected countries', number(m.countries), `Known for ${share(c.country, c.total)} of claims`, 'ransom-regions'),
            kpi('Affected sectors', number(m.sectors), `Known for ${share(c.sector, c.total)} of claims`, 'ransom-trends'),
            kpi('Reported by both sources', share(c.both_sources, c.total), `${number(c.reports)} reports made ${number(c.total)} records`, '', 'Reports of the same victim are counted once.')])}
            <p class="hd-muted ri-note">${CLAIM} ${esc(period(d.period))}.</p>
            <section class="sigma-panel dc-panel"><div class="ti-panel-head"><h4>Claimed victims per ${UNIT[autoUnit(d.period.days)]}</h4><button type="button" class="ti-all" data-ri-tab="ransom-trends">Activity & Trends ${icon('chevron_right')}</button></div>${chartBox('ri-timeline', 'dc-tall')}</section>
            <div class="ri-two ri-wide-left">${panel('Claimed victims by country', '<div id="ri-map"></div>', { tab: 'ransom-regions', all: 'Regions & Countries' })}
                ${panel('Most affected countries', d.countries.length ? rank(d.countries.slice(0, 8), { name: countryName, attrs: r => `data-ri-victims='${esc(JSON.stringify({ country: r.country_code || r.name }))}'`, denominator: c.country }) : none('No claim in this period names a country.'), { note: `Share of the ${number(c.country)} claims with a known country` })}</div>
            ${geoNotice(c, d)}
            <div class="ri-two">${panel('Most active groups', d.groups.length ? rank(d.groups.slice(0, 8), { name: g => `<span>${esc(g.name)}</span>`, attrs: g => `data-ri-group="${esc(g.key)}"`, denominator: c.total }) : none('No claims in this period.'), { tab: 'ransom-groups', note: `Share of all ${number(c.total)} claims` })}
                ${panel('Affected sectors', d.sectors.length ? rank(d.sectors.slice(0, 8), { name: s => `<span>${esc(s.name)}</span>`, attrs: s => `data-ri-victims='${esc(JSON.stringify({ sector: s.name }))}'`, denominator: c.sector }) : none('No claim in this period names a sector.'), { note: `Share of the ${number(c.sector)} claims with a known sector` })}</div>
            ${panel('Recently reported victims', d.recent.map(victimRow).join('') || none('No claims in this period.'), { tab: 'ransom-victims' })}`;
        const b = buckets(d.timeline.start, d.timeline.values, autoUnit(d.period.days));
        window.MantisCharts.bar($('ri-timeline'), { labels: b.labels, datasets: [{ label: 'Claimed victims', data: b.sums }], emptyText: 'No claims in this period' });
        window.MantisCharts.worldMap($('ri-map'), { rows: d.countries, noun: 'claimed victims', total: c.country, emptyNote: 'No claim with this country', onSelect: code => open('ransom-victims', { country: code }) });
    }

    function victims(d) {
        toolbar(d.facets);
        const c = d.coverage;
        $('ri-content').innerHTML = `${kpis([
            kpi('Unique reported victims', number(c.total), `From ${plural(c.reports, 'report')}`, '', 'Reports of the same victim from both sources are counted once.'),
            kpi('Geographic coverage', share(c.country, c.total), `${number(c.country)} of ${number(c.total)} name a country`, '', 'Claims with a known country, divided by all claims shown.'),
            kpi('Sector coverage', share(c.sector, c.total), `${number(c.sector)} of ${number(c.total)} name a sector`, '', 'Claims with a known sector, divided by all claims shown.'),
            kpi('Evidence coverage', share(c.evidence, c.total), `${number(c.evidence)} have evidence attached`, '', 'Claims with a leak page screenshot, press report or infostealer data. Evidence does not prove the incident.')])}
            <p class="hd-muted ri-note">${esc(period(d.period))}. ${c.sources.map(s => `${esc(s.name)} ${number(s.count)}`).join(', ')}, both ${number(c.both_sources)}. ${CLAIM}</p>
            ${d.victims.length ? table([['Victim', 'name', '', 'asc'], ['Ransomware Group', 'group', '', 'asc'], ['Country', 'country', '', 'asc'], ['Sector', 'sector', '', 'asc'], ['Reported', 'date'], ['Evidence', 'evidence'], ['Sources', 'sources'], ['Actions']], d.victims.map(v => `<tr>
                <td><button type="button" class="ti-linkbtn" data-ri-victim="${esc(v.id)}">${esc(v.name)}</button>${v.domain && v.domain !== v.name.toLowerCase() ? `<p class="vi-summary">${esc(v.domain)}</p>` : ''}</td>
                <td>${groupLink(v.group_key, v.group)}${v.conflict ? `<p class="vi-summary">Sources disagree</p>` : ''}</td><td>${country(v)}</td><td>${v.sector ? esc(v.sector) : muted('Unknown')}</td><td><span class="ri-date">${esc(day(v.reported_at))}</span></td><td>${evidence(v.evidence)}</td><td>${esc(v.sources.join(', '))}</td>
                ${actions(button('Inspect', 'visibility', `data-ri-victim="${esc(v.id)}"`), menuItem('Open group', 'groups', `data-ri-group="${esc(v.group_key)}"`) + menuItem('Copy name', 'content_copy', `data-ri-copy="${esc(v.name)}"`) + (v.domain ? menuItem('Copy website', 'content_copy', `data-ri-copy="${esc(v.domain)}"`) : ''))}</tr>`)) : nothing('victims')}`;
    }

    const groupStatus = (s, rules) => badge(s === 'Active' ? 'valid' : 'neutral', s, { Active: `Claimed a victim in the last ${rules.active} days`, Quiet: `Last claim ${rules.active} to ${rules.quiet} days ago`, Inactive: `No leak-site claim for more than ${rules.quiet} days. Absence of recent claims does not confirm the group has ceased operations; groups may rebrand or extort privately.`, Unknown: 'No dated claim is available' }[s]);
    function groups(d) {
        toolbar();
        const s = d.statuses;
        $('ri-content').innerHTML = `<p class="hd-muted ri-note">${number(d.total)} known groups: ${number(s.Active || 0)} active, ${number(s.Quiet || 0)} quiet, ${number(s.Inactive || 0)} inactive, ${number(s.Unknown || 0)} without dated claims. Active means a claim in the last ${d.rules.active} days. Inactive means no recent leak-site claims, which does not prove the group has ceased operations. Recent victims cover ${esc(period(d.period))}.</p>
            ${d.groups.length ? table([['Ransomware Group', 'name', '', 'asc'], ['Status', 'status', '', 'asc'], ['Total Reported Victims', 'total', 'hd-num'], ['Recent Victims', 'recent', 'hd-num'], ['Last Activity', 'last'], ['Sources'], ['Actions']], d.groups.map(g => `<tr>
                <td>${groupLink(g.key, g.name)}${g.aliases.length ? `<p class="vi-summary">Also ${esc(g.aliases.join(', '))}</p>` : ''}</td><td>${groupStatus(g.status, d.rules)}</td><td class="hd-num" title="All years">${g.total === null ? muted('Unavailable') : number(g.total)}</td>
                <td class="hd-num">${g.recent === null ? muted('Unavailable') : number(g.recent)}</td><td><span class="ri-date">${g.last_activity ? esc(day(g.last_activity)) : muted('Unknown')}</span></td><td>${esc(g.sources.join(', '))}</td>
                ${actions(button('Inspect', 'visibility', `data-ri-group="${esc(g.key)}"`), menuItem('Show victims', 'domain', `data-ri-victims='${esc(JSON.stringify({ group: g.key }))}'`) + menuItem('Copy name', 'content_copy', `data-ri-copy="${esc(g.name)}"`))}</tr>`)) : nothing('groups')}`;
    }

    function trends(d) {
        const m = d.metrics, was = m.previous;
        if (!$('ri-trend-q')) { $('ri-toolbar').innerHTML = ''; }
        const movers = (rows, text) => rows.length ? rows.map(g => `<button type="button" class="ti-row" data-ri-group="${esc(g.key)}"><span class="ti-row-main"><strong>${esc(g.name)}</strong><small>${number(g.previous)} before, ${number(g.current)} now</small></span><span class="ti-row-side">${change(g.change)}</span></button>`).join('') : none(text);
        const typing = document.activeElement?.id === 'ri-trend-q' ? document.activeElement.selectionStart : -1;
        $('ri-content').innerHTML = `${kpis([
            kpi('Reported victims', number(m.current), `${number(was)} in the previous period`, 'ransom-victims', CLAIM),
            kpi('Change', `${m.change > 0 ? '+' : ''}${number(m.change)}`, m.percent === null ? 'No earlier claims to compare' : `${m.percent > 0 ? '+' : ''}${m.percent}% against the previous period`),
            kpi('Active groups observed', number(m.active_groups), `${number(m.previous_groups)} in the previous period`, 'ransom-groups'),
            kpi('Newly observed groups', number(m.new_groups), 'First claim in this period', '', 'These groups appeared in the sources for the first time. They can be older, or a new name for a known group.')])}
            <p class="hd-muted ri-note">${esc(period(d.period))} against ${esc(period({ start: d.period.previous_start, end: d.period.previous_end }))}. Dates show when a claim was published, not when the attack happened. Recent claims can still arrive late.</p>
            <section class="sigma-panel dc-panel"><div class="ti-panel-head"><h4>Claimed victims, current and previous period</h4><div class="mantis-tabs ti-switch ri-units" id="ri-units"></div></div>${chartBox('ri-timeline', 'dc-tall')}</section>
            <div class="ri-three">${panel('Most active groups', chartBox('ri-top'), { tab: 'ransom-groups' })}${panel('Largest increases', movers(d.increases, 'No group published more claims.'))}${panel('Largest decreases', movers(d.decreases, 'No group published fewer claims.'))}</div>
            <div class="ri-two">${panel('Affected countries', d.countries.length ? rank(d.countries, { name: countryName, attrs: r => `data-ri-victims='${esc(JSON.stringify({ country: r.country_code || r.name }))}'`, denominator: d.coverage.country }) : none('No claim in this period names a country.'), { tab: 'ransom-regions', all: 'Regions & Countries', note: `Known for ${share(d.coverage.country, d.coverage.total)} of claims` })}
                ${panel('Affected sectors', d.sectors.length ? rank(d.sectors, { name: s => `<span>${esc(s.name)}</span>`, denominator: d.coverage.sector }) : none('No claim in this period names a sector.'), { note: `Known for ${share(d.coverage.sector, d.coverage.total)} of claims` })}</div>
            <div class="ti-list-head"><h4>Group comparison</h4><div class="sigma-search-wrap ri-inline-search">${icon('search')}<input type="text" id="ri-trend-q" class="sigma-search-input" data-ri-filter="q" placeholder="Search group" aria-label="Search group" value="${esc(view().filters.q || '')}"></div></div>
            ${d.groups.length ? table([['Ransomware Group', 'name', '', 'asc'], ['Current Period', 'current', 'hd-num'], ['Previous Period', 'previous', 'hd-num'], ['Absolute Change', 'change', 'hd-num'], ['Percentage Change', 'percent', 'hd-num']], d.groups.map(g => `<tr><td>${groupLink(g.key, g.name)}</td><td class="hd-num">${number(g.current)}</td><td class="hd-num">${number(g.previous)}</td>
                <td class="hd-num">${change(g.change)}</td><td class="hd-num">${g.percent === null ? `<span class="hd-muted" title="No claims in the previous period, so a percentage cannot be calculated">New activity</span>` : `${g.percent > 0 ? '+' : ''}${g.percent}%`}</td></tr>`), 'ri-compare') : nothing('groups')}`;
        renderTrendChart();
        window.MantisCharts.bar($('ri-top'), { labels: d.top.map(g => g.name), datasets: [{ label: 'Claimed victims', data: d.top.map(g => g.current) }], horizontal: true, onSelect: i => dossier(d.top[i].key), emptyText: 'No claims in this period' });
        if (typing >= 0) { $('ri-trend-q').focus(); $('ri-trend-q').setSelectionRange(typing, typing); }
    }
    function renderTrendChart() {
        const d = state.data, unit = state.unit || autoUnit(d.period.days);
        const units = Object.entries({ day: 'Daily', week: 'Weekly', month: 'Monthly' }).filter(([u]) => u === 'day' || (u === 'week' ? d.period.days > 7 : d.period.days >= 90));
        $('ri-units').innerHTML = units.map(([u, label]) => `<button type="button" class="${u === unit ? 'active' : ''}" aria-pressed="${u === unit}" data-ri-unit="${u}" title="${u === 'month' ? '30-day blocks' : ''}">${label}</button>`).join('');
        const now = buckets(d.period.start, d.timeline.current, unit), before = buckets(d.period.start, d.timeline.previous, unit);
        window.MantisCharts.line($('ri-timeline'), { labels: now.labels, datasets: [{ label: 'Current period', data: now.sums }, { label: 'Previous period', data: before.sums, color: '#64748b' }], emptyText: 'No claims in this period' });
    }

    function select(filters) { state.views['ransom-regions'].filters = filters && Object.values(filters)[0] ? filters : {}; load(); }
    function regions(d) {
        const c = d.coverage, top = d.countries[0], s = d.selected;
        $('ri-content').innerHTML = `${kpis([kpi('Affected countries', number(d.countries.length), 'Named in at least one claim'), kpi('Affected regions', number(d.regions.length), 'With at least one claim'),
            kpi('Most affected country', top ? `<span class="ri-top-country">${countryHtml(top.name, top.country_code)}</span>` : '–', top ? `${plural(top.count, 'claim')}, ${share(top.count, c.country)} of located claims` : 'No country known'),
            kpi('Geographic coverage', share(c.country, c.total), `${number(c.country)} of ${number(c.total)} claims`, '', 'Claims with a known country, divided by all claims in the period. The others are unknown, not zero.')])}
            <p class="hd-muted ri-note">${esc(period(d.period))}. Percentages use the ${number(c.country)} claims with a known country. ${CLAIM}</p>
            <section class="sigma-panel dc-panel"><div class="ti-panel-head"><h4>Claimed victims by country</h4>${d.countries.some(r => /^[A-Z]{2}$/.test(r.country_code || '')) && window.MantisStudio ? button('Create Map Chart', 'map', 'data-ri-map') : ''}</div><div id="ri-map"></div></section>
            ${s ? selection(s) : ''}
            <div class="ri-two ri-wide-right">${panel('Regions', d.regions.length ? rank(d.regions, { name: r => `<span>${esc(r.name)}</span>`, attrs: r => `data-ri-region="${esc(view().filters.region === r.name ? '' : r.name)}" aria-pressed="${view().filters.region === r.name}"`, denominator: c.country }) : none('No region is known.'))}
                <section class="sigma-panel ti-panel"><div class="ti-panel-head"><h4>Countries</h4><div class="ri-inline"><input type="text" id="ri-region-search" class="hd-input" placeholder="Search country" aria-label="Search country" value="${esc(state.regionSearch)}"><select id="ri-region-sort" class="sigma-filter-select" aria-label="Sort countries">${option('count', 'Most claims', state.regionSort)}${option('name', 'Name', state.regionSort)}</select></div></div><div id="ri-countries"></div></section></div>${geoNotice(c, d)}`;
        window.MantisCharts.worldMap($('ri-map'), { rows: d.countries, noun: 'claimed victims', total: c.country, selected: view().filters.country, emptyNote: 'No claim with this country', onSelect: code => select({ country: code === view().filters.country ? '' : code }) });
        countryRanking();
    }
    /** Explicit analyst action: copy the loaded country aggregate into an editable Map Chart document. */
    async function createMapChart(control) {
        const d = state.data, c = d.coverage;
        const rows = d.countries.filter(r => /^[A-Z]{2}$/.test(r.country_code || '') && Number(r.count) > 0);
        if (!rows.length) return;
        const max = Math.max(...rows.map(r => Number(r.count)));
        const bands = [[0.5, '#ef4444'], [0.2, '#f97316'], [0.05, '#eab308'], [0, '#38bdf8']];
        const members = bands.map(() => []);
        for (const r of rows) members[bands.findIndex(([part]) => Number(r.count) >= Math.max(1, max * part))].push(r);
        const legendItems = [], targetingData = {};
        members.forEach((list, i) => {
            if (!list.length) return;
            const counts = list.map(r => Number(r.count)), low = Math.min(...counts), high = Math.max(...counts);
            legendItems.push({ id: `l${i + 1}`, color: bands[i][1], label: low === high ? plural(low, 'claim') : `${number(low)}–${number(high)} claims` });
            for (const r of list) targetingData[r.country_code] = { color: bands[i][1], label: `${r.name}: ${plural(r.count, 'claim')}` };
        });
        const when = period(d.period) || 'loaded period';
        const payload = {
            title: `Claimed ransomware victims by country (${when})`, theme: 'crimson-threat', region: 'world', labelMode: 'targeted',
            legendTitle: `Source-reported claims, ${share(c.country, c.total)} located`, legendItems, targetingData, showLegend: true,
            source: { module: 'Ransomware Monitor', period: when, located_claims: c.country, total_claims: c.total,
                note: 'Leak-site claims as reported by the source. Claims without a known country are not shown and are not zero.' },
        };
        control.disabled = true;
        try {
            await window.MantisStudio.openWithGeneratedDocument('mapchart', payload.title, payload);
        } catch (err) {
            window.showNotification?.(`The map could not be created: ${err.message}`, 'error');
        } finally {
            control.disabled = false;
        }
    }
    function countryRanking() {
        const d = state.data, q = state.regionSearch.trim().toLowerCase(), region = view().filters.region;
        let rows = d.countries.filter(r => (!region || r.region === region) && (!q || r.name.toLowerCase().includes(q)));
        if (state.regionSort === 'name') rows = [...rows].sort((a, b) => a.name.localeCompare(b.name));
        $('ri-countries').innerHTML = rows.length ? `<div class="ri-columns">${rank(rows, { name: countryName, attrs: r => `data-ri-country="${esc(r.country_code || r.name)}"`, max: d.countries[0].count, denominator: d.coverage.country })}</div>` : none('No country matches.');
    }
    function selection(s) {
        const filters = s.country ? { country: s.country_code || s.country } : { region: s.region };
        return `<section class="sigma-panel ri-selection"><div class="ti-panel-head"><h4>${s.country ? countryHtml(s.country, s.country_code) : esc(s.region)}</h4><div class="hd-action-row">${button('View All Victims', 'domain', `data-ri-victims='${esc(JSON.stringify(filters))}'`)}${button('Clear selection', 'close', 'data-ri-region=""')}</div></div>
            <p class="hd-muted ri-note">${plural(s.total, 'claim')}, ${share(s.share, 1)} of located claims. Sector is known for ${number(s.coverage.sector)}, evidence for ${number(s.coverage.evidence)}.</p>
            <div class="ri-three"><div><h5>Most active groups</h5>${rank(s.groups, { name: g => `<span>${esc(g.name)}</span>`, attrs: g => `data-ri-group="${esc(g.key)}"`, denominator: s.total })}</div><div><h5>Most affected sectors</h5>${s.sectors.length ? rank(s.sectors, { name: x => `<span>${esc(x.name)}</span>`, denominator: s.coverage.sector }) : none('No sector is known.')}</div>
                <div><h5>Recent victims</h5>${s.recent.map(victimRow).join('') || none('No claims in this period.')}</div></div></section>`;
    }

    const noteGroups = n => n.groups.map(g => g.listed ? groupLink(g.key, g.name) : `<span title="No claims are known for this name">${esc(g.name)}</span>`).join(', ') || muted('Unknown');
    function notes(d) {
        toolbar(d.facets);
        $('ri-content').innerHTML = `<p class="hd-muted ri-note">${plural(d.total, 'different note')}. ${d.copies ? `${plural(d.copies, 'identical copy', 'identical copies')} from other sources ${d.copies === 1 ? 'is' : 'are'} listed once with every source.` : ''}</p>${d.notes.length ? table([['Filename', 'name', '', 'asc'], ['Ransomware Group', 'group', '', 'asc'], ['Content Preview'], ['Source', 'source', '', 'asc'], ['Date Added', 'date'], ['Actions']], d.notes.map(n => {
            const id = esc(n.id), more = menuItem('Copy content', 'content_copy', `data-ri-download="copy:${id}"`) + menuItem('Download as text', 'download', `data-ri-download="file:${id}"`) + (editable(n) ? menuItem('Edit', 'edit', `data-ri-edit="${id}"`) + `<button type="button" class="danger" data-ri-delete="${id}" data-ri-name="${esc(n.filename)}">${icon('delete')} Delete</button>` : '');
            return `<tr><td><button type="button" class="ti-linkbtn hd-mono" data-ri-note="${id}">${esc(n.filename)}</button></td><td>${noteGroups(n)}</td><td><p class="vi-summary ri-preview">${n.preview ? esc(n.preview) : 'No text available'}</p></td><td>${esc(n.sources.join(', '))}</td>
                <td>${n.date ? `<span class="ri-date" title="${esc(n.date_kind)}">${esc(day(n.date))}</span>` : muted('Not published')}</td>${actions(button('Inspect', 'visibility', `data-ri-note="${id}"`), more)}</tr>`;
        }), 'ri-notes') : nothing('ransom notes')}`;
    }

    const coin = w => COINS.includes(w.chain) ? `<img class="ri-coin" src="assets/currency-logos/${w.chain}.svg" alt="" width="18" height="18">` : icon('account_balance_wallet');
    const short = a => a.length > 24 ? `${a.slice(0, 12)}…${a.slice(-10)}` : a;
    function wallets(d) {
        toolbar(d.facets);
        $('ri-content').innerHTML = `<p class="hd-muted ri-note">${plural(d.total, 'wallet')} that public sources associate with ransomware groups. An association does not prove who controls a wallet.</p>${d.wallets.length ? table([['Cryptocurrency', 'currency', '', 'asc'], ['Wallet Address'], ['Ransomware Group', 'group', '', 'asc'], ['Transactions', 'transactions', 'hd-num'], ['Last Activity', 'last'], ['Source', 'source', '', 'asc'], ['Actions']], d.wallets.map(w => `<tr>
            <td><span class="ri-country">${coin(w)}${esc(w.currency)}</span></td><td><span class="ri-address"><code title="${esc(w.address)}">${esc(short(w.address))}</code><button type="button" class="sgm-icon-btn" data-ri-copy="${esc(w.address)}" title="Copy address" aria-label="Copy address">${icon('content_copy')}</button></span></td>
            <td>${noteGroups(w)}</td><td class="hd-num">${w.transactions === null ? muted('Unavailable') : number(w.transactions)}</td><td><span class="ri-date">${w.last_transaction ? esc(day(w.last_transaction)) : muted(w.transactions === 0 ? 'No transactions' : 'Unknown')}</span></td><td>${esc(w.sources.join(', '))}</td>
            ${actions(button('Inspect', 'visibility', `data-ri-wallet="${esc(w.id)}"`), menuItem('Copy address', 'content_copy', `data-ri-copy="${esc(w.address)}"`) + (safeUrl(w.explorer) ? `<a href="${esc(w.explorer)}" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} Open blockchain explorer</a>` : ''))}</tr>`)) : nothing('wallets')}`;
    }

    const RENDER = { 'ransom-overview': overview, 'ransom-victims': victims, 'ransom-groups': groups, 'ransom-trends': trends, 'ransom-regions': regions, 'ransom-notes': notes, 'ransom-crypto': wallets };

    // ---- Dialogs ----
    const facts = rows => `<dl class="hd-meta-list">${rows.filter(r => r[1]).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`;
    const section = (title, body, note = '') => `<section class="ri-section"><h4>${esc(title)}</h4>${note ? `<p class="hd-muted ri-note">${esc(note)}</p>` : ''}${body}</section>`;
    let dialogSeq = 0;
    /** Opens at once with a loading state; delayed responses from an earlier dialog cannot overwrite a newer one. */
    async function loadDialog(title, request, draw) {
        const req = ++dialogSeq;
        const modal = dialog({ title, body: stateHtml('loading', 'Loading'), footer: '<span></span>' });
        try {
            const data = await request();
            if (!modal.isConnected || req !== dialogSeq) return;
            const { body, footer = '', heading, tag = '' } = draw(data);
            modal.querySelector('.mantis-modal-body').innerHTML = body;
            modal.querySelector('.sigma-modal-footer').innerHTML = footer;
            modal.querySelector('.sigma-modal-footer').hidden = !footer;
            if (heading) modal.querySelector('.sigma-modal-topbar-left').innerHTML = `<h3>${esc(heading)}</h3>${tag}`;
            return modal;
        } catch (error) {
            if (modal.isConnected && req === dialogSeq) modal.querySelector('.mantis-modal-body').innerHTML = stateHtml('error', 'The record could not be loaded', error.message);
        }
    }

    let toCase = null; // evidence record of the open dialog
    const snapshot = values => Object.fromEntries(Object.entries(values).filter(([, x]) => Array.isArray(x) ? x.length : x !== null && x !== undefined && x !== ''));
    const inspectVictim = id => loadDialog('Claimed victim', () => post('victims', { id }), ({ victim: v }) => {
        const o = v.observations;
        toCase = () => ({ kind: 'ransomware_claim', title: `${v.name}, claimed by ${v.group}`, source: [...new Set(o.map(x => x.source))].join(', '), record_id: v.id, url: o.map(x => x.url).find(safeUrl) || '', published_at: v.reported_at, snapshot: snapshot({ victim: v.name, ransomware_group: v.group, website: v.domain, country: v.country, sector: v.sector, first_reported: v.reported_at, status: 'Claimed by the group, not confirmed' }) });
        return { heading: v.name, footer: `${button('Add to Case', 'add', 'data-ri-case')}${button('Open group', 'groups', `data-ri-group="${esc(v.group_key)}"`)}${button('Search CTI Articles', 'article', `data-ri-cti-search="${esc(v.name)}"`)}${v.domain ? button('Prefill IOC Search', 'search', `data-ri-ioc="${esc(v.domain)}"`) : ''}${button('Copy name', 'content_copy', `data-ri-copy="${esc(v.name)}"`)}`, body: `
            <p class="hd-alert">${icon('info')} <span>The ransomware group published this claim. MANTIS has no confirmation of the incident.</span></p>
            ${section('Organization', facts([['Name', esc(v.name)], ['Website', v.domain ? `<span class="hd-mono">${esc(v.domain)}</span>` : muted('Unknown')], ['Country', country(v)], ['Region', v.region ? esc(v.region) : muted('Unknown')], ['Sector', v.sector ? esc(v.sector) : muted('Unknown')]]) + (v.description ? `<p class="ri-text">${esc(v.description)}</p>` : ''))}
            ${section('Claim', facts([['Ransomware group', groupLink(v.group_key, v.group)], ['First reported', esc(stamp(v.reported_at))], ['Estimated attack date', v.attack_at ? `${esc(day(v.attack_at))} ${muted('from Ransomware.live')}` : muted('Unknown')], ['Data volume claimed', o.map(x => x.data_size).filter(Boolean).map(esc)[0]]]))}
            ${v.conflicts.length ? section('Sources disagree', v.conflicts.map(c => `<p class="ri-text"><strong>${esc(c.field)}:</strong> ${c.values.map(x => `${esc(x.value)} (${esc(x.source)})`).join(', ')}</p>`).join('')) : ''}
            ${section('Evidence', v.evidence.length ? `<ul class="ca-points">${[...new Set(o.flatMap(x => [x.screenshot && `<li>${link(x.screenshot, 'Leak page screenshot')} ${muted(x.source)}</li>`, x.press && `<li>${link(x.press, 'Press report')} ${muted(x.source)}</li>`, x.infostealer && `<li>Ransomware.live lists infostealer data for this organization</li>`]).filter(Boolean))].join('')}</ul>` : none('No source attached evidence to this claim.'))}
            ${section('Source records', `<div class="hd-table-wrap"><table class="hd-table"><thead><tr><th>Source</th><th>Name in source</th><th>Group in source</th><th>Reported</th><th>Reference</th></tr></thead><tbody>${o.map(x => `<tr><td>${esc(x.source)}</td><td>${esc(x.name)}</td><td>${esc(x.group)}</td><td>${esc(stamp(x.reported_at))}</td><td>${x.url ? link(x.url, 'Open') : muted('None')}</td></tr>`).join('')}</tbody></table></div>`)}` };
    });

    const dossier = group => loadDialog('Ransomware group', () => getProfile(group), d => {
        const g = d.group, counts = Object.entries(g.source_counts).filter(([, n]) => n !== null);
        setTimeout(() => $('ri-group-chart') && window.MantisCharts.bar($('ri-group-chart'), { labels: d.timeline.months.map(m => new Date(`${m}-15T00:00:00`).toLocaleDateString(undefined, { month: 'short', year: 'numeric' })), datasets: [{ label: 'Claimed victims', data: d.timeline.values }], emptyText: 'No claims in the last 24 months' }));
        toCase = () => ({ kind: 'ransomware_group', title: `Ransomware group ${g.name}`, source: 'Ransomware Intelligence', record_id: g.key, url: d.links.map(l => l.url).find(safeUrl) || '', snapshot: snapshot({ group: g.name, also_known_as: g.aliases, status: g.status, first_seen: g.first_seen, last_activity: g.last_activity, reported_victims: g.total, countries: (d.countries || []).slice(0, 8).map(c => c.name), sectors: (d.sectors || []).slice(0, 8).map(s => s.name), ttps: (d.ttps || []).map(t => t.tactic_name || t.name || t.tactic).filter(Boolean).slice(0, 12), vulnerabilities: (d.vulnerabilities || []).map(v => v.CVE || v.cve || v.name).filter(Boolean).slice(0, 20), tools: (d.tools || []).map(t => t.name || t).filter(Boolean).slice(0, 20), sources: g.sources || [], verification: 'Source-reported group intelligence; claims are not verified incidents' }) });
        const small = (columns, rows) => `<div class="hd-table-wrap"><table class="hd-table"><thead><tr>${columns.map(c => `<th>${c}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
        const renderCve = v => {
            const cve = String(v.CVE || v.cve || v.name || '').trim();
            const label = /^CVE-\d{4}-\d{4,}$/i.test(cve)
                ? `<button type="button" class="ti-linkbtn hd-mono" data-ri-cve="${esc(cve.toUpperCase())}" title="Inspect in Vulnerability Intel">${esc(cve.toUpperCase())}</button>`
                : `<span class="hd-mono">${esc(cve)}</span>`;
            return `<p class="ri-text">${label} ${esc([v.Vendor || v.vendor, v.Product || v.product].filter(Boolean).join(' '))}</p>`;
        };
        const toolsHtml = (d.tools || []).length
            ? `<div class="mantis-chips">${d.tools.map(t => { const name = String(t.name || t || '').trim(); return name ? `<button type="button" class="mantis-chip" data-ri-kb-section="malware-tools" data-ri-kb-query="${esc(name)}" title="Search in Malware &amp; Tools">${esc(name)}${t.category ? ` (${esc(t.category)})` : ''}</button>` : ''; }).join('')}</div><p class="hd-muted">Source-reported tool usage (Ransomware.live); not independently verified by MANTIS.</p>`
            : '';
        const walletBody = d.wallets_loaded === false
            ? stateHtml('loading', 'Loading wallet index…', 'Wallet associations are warming in the background. Reopen this dossier in a moment or open the Crypto Wallets tab.')
            : (d.wallets.length ? small(['Currency', 'Address', 'Transactions'], d.wallets.map(w => `<tr><td>${esc(w.currency)}</td><td><button type="button" class="ti-linkbtn hd-mono" title="${esc(w.address)}" data-ri-wallet="${esc(w.id)}">${esc(short(w.address))}</button></td><td>${w.transactions === null ? muted('Unavailable') : number(w.transactions)}</td></tr>`)) : none('No wallet is associated with this group.'));
        const ctiBlock = d.cti_mentions?.articles?.length
            ? `<ul class="kb-list">${d.cti_mentions.articles.map(a => `<li><button type="button" class="tgm-more" data-ri-cti-article="${esc(a.id)}">${esc(a.title || 'Untitled')}</button><span class="hd-muted">${esc(a.source || '')}${a.published ? ` · ${esc(day(a.published))}` : ''}</span></li>`).join('')}</ul>`
            : `<p class="hd-muted">No local CTI articles matched this group name. <button type="button" class="tgm-more" data-ri-cti-search="${esc(g.name)}">Search CTI Articles</button></p>`;
        return { heading: g.name, tag: groupStatus(g.status, d.rules), footer: `${button('Add to Case', 'add', 'data-ri-case')}${button('View All Victims', 'domain', `data-ri-victims='${esc(JSON.stringify({ group: g.key }))}'`)}${button('Threat Actors', 'groups', `data-ri-kb-section="threat-actor" data-ri-kb-query="${esc(g.name)}"`)}${button('Malware & Tools', 'bug_report', `data-ri-kb-section="malware-tools" data-ri-kb-query="${esc(g.name)}"`)}${button('Search CTI Articles', 'article', `data-ri-cti-search="${esc(g.name)}"`)}${d.note_count ? button('Ransom notes', 'description', `data-ri-notes="${esc(g.key)}"`) : ''}`, body: `
            ${section('Overview', `${d.descriptions.map(x => `<div class="ri-text">${window.MantisUtils.markdown(x.text)}<small class="hd-muted">${esc(x.source)}</small></div>`).join('') || none('No source describes this group.')}${facts([['Also known as', g.aliases.length ? esc(g.aliases.join(', ')) : muted('No other names')], ['First seen', g.first_seen ? esc(day(g.first_seen)) : muted('Unknown')], ['Last activity', g.last_activity ? esc(day(g.last_activity)) : muted('Unknown')]])}`)}
            ${section('Activity', `${facts([['Total reported victims', g.total === null ? muted('Unavailable') : `${number(g.total)} ${muted('all years')}`], ['Recent victims', `${number(g.recent)} ${muted(period(d.period))}`], ['Per source', counts.map(([s, n]) => `${esc(s)} ${number(n)}`).join(', ')]])}<div class="dc-chart" id="ri-group-chart"></div>`, 'Claims per month, last 24 months')}
            <div class="ri-two">${section('Targeted countries', d.countries.length ? rank(d.countries.slice(0, 8), { name: countryName, denominator: d.coverage.country }) : none('No claim names a country.'), `Known for ${number(d.coverage.country)} of ${number(d.coverage.total)} claims`)}${section('Targeted sectors', d.sectors.length ? rank(d.sectors.slice(0, 8), { name: s => `<span>${esc(s.name)}</span>`, denominator: d.coverage.sector }) : none('No claim names a sector.'), `Known for ${number(d.coverage.sector)} of ${number(d.coverage.total)} claims`)}</div>
            ${section('Recent victims', d.victims.map(victimRow).join('') || none('No claims are known.'))}
            ${d.ttps.length || d.vulnerabilities.length || toolsHtml ? section('Techniques, tools and vulnerabilities', `${d.ttps.map(t => `<p class="ri-text"><strong>${esc(t.tactic_name || t.name || t.tactic || '')}</strong> ${esc((t.techniques || []).map(x => x.technique_name || x.name || x).join(', '))}</p>`).join('')}${d.vulnerabilities.map(renderCve).join('')}${toolsHtml}`, 'Listed by Ransomware.live (source-reported)') : ''}
            ${section(`Local CTI Articles (${number(d.cti_mentions?.total || 0)})`, ctiBlock, 'Local library text matches only; review relevance before attribution.')}
            ${section(`Ransom notes (${number(d.note_count)})`, d.notes.length ? small(['Filename', 'Source', 'Date added'], d.notes.map(n => `<tr><td><button type="button" class="ti-linkbtn hd-mono" data-ri-note="${esc(n.id)}">${esc(n.filename)}</button></td><td>${esc(n.sources.join(', '))}</td><td>${n.date ? esc(day(n.date)) : muted('Not published')}</td></tr>`)) : none('No note is stored for this group.'))}
            ${section(`Sites (${number(d.infrastructure.length)})`, d.infrastructure.length ? small(['Address', 'Type', 'Status', 'Source'], d.infrastructure.slice(0, 30).map(s => `<tr><td class="hd-mono">${esc(s.address)}</td><td>${esc(s.type || 'Unknown')}</td><td>${s.status === 'UNKNOWN' ? muted('Unknown') : esc(s.status[0] + s.status.slice(1).toLowerCase())}</td><td>${esc((s.sources || [s.source]).join(', '))}</td></tr>`)) : none('No site is known.'), 'Addresses are shown as text and are never opened by MANTIS.')}
            ${section(d.wallets_loaded === false ? 'Crypto wallets (loading)' : `Crypto wallets (${number(d.wallet_count)})`, walletBody)}
            ${section('References', `<ul class="ca-points">${d.links.map(l => `<li>${link(l.url, l.title)}</li>`).join('')}</ul><p class="hd-muted">${d.checked.map(c => c.ok ? `${esc(c.source)} synchronized ${esc(stamp(c.fetched_at))}` : `${esc(c.source)} group page not available`).join('. ')}.</p>`)}` };
    }).then(modal => modal?.querySelector('[data-ri-notes]')?.addEventListener('click', event => { event.stopPropagation(); open('ransom-notes', { group: event.currentTarget.dataset.riNotes }); }));
    const getProfile = group => post('group-profile', { group });

    // The administrator and the author change an own note, everyone reads it.
    const mine = n => !window.MantisAuth?.isServerMode() || n.custom?.author === window.MantisAuth.getUser()?.username;
    const editable = n => n.is_custom && (mine(n) || window.MantisAuth.isAdmin());
    const noteCache = new Map();
    const getNote = async id => { if (!noteCache.has(id)) { const d = await post('ransom-notes', { id }); if (d.note.is_custom) return d; noteCache.set(id, d); } return noteCache.get(id); };
    const inspectNote = id => loadDialog('Ransom note', () => getNote(id), ({ note: n, variants }) => {
        const c = n.custom || {}, own = Object.entries({ family: 'Family', contact_email: 'Contact email', contact_onion: 'Negotiation site', contact_matrix: 'Other contact', ransom_amount: 'Demand', crypto_wallet: 'Wallet', analyst_notes: 'Your notes' }).map(([k, label]) => [label, c[k] ? esc(c[k]) : '']);
        toCase = () => ({ kind: 'reference', title: `Ransom note ${n.filename}`, source: (n.sources || []).join(', ') || 'Ransomware Intelligence', record_id: String(n.id), url: (n.references || []).map(r => r.url).find(safeUrl) || '', published_at: n.date || '', snapshot: snapshot({ evidence_type: 'ransom_note', filename: n.filename, groups: (n.groups || []).map(g => g.name), sha256: n.sha256, size: n.size, sources: n.sources || [], verification: 'Source-archived ransom note metadata' }) });
        return { heading: n.filename, tag: badge('neutral', n.is_custom ? (mine(n) ? 'Added by you' : `Added by ${n.custom?.author}`) : n.sources.join(', ')), footer: `${button('Add to Case', 'add', 'data-ri-case')}${editable(n) ? button('Edit', 'edit', `data-ri-edit="${esc(n.id)}"`) : ''}${button('Copy', 'content_copy', `data-ri-download="copy:${esc(n.id)}"`)}${button('Download as text', 'download', `data-ri-download="file:${esc(n.id)}"`)}`, body: `
            ${facts([['Ransomware group', noteGroups(n)], ['Other filenames', esc(n.filenames.slice(1).join(', '))], [n.date_kind || 'Date', n.date ? esc(stamp(n.date)) : muted('Not published by the source')], ['Size', `${number(n.size)} bytes`], ['SHA-256 of the text', n.sha256 ? `<span class="hd-mono">${esc(n.sha256)}</span>` : ''], ...own])}
            <div class="ti-list-head"><h4>Content</h4><label class="ri-wrap"><input type="checkbox" id="ri-wrap" checked> Wrap lines</label></div>
            ${n.content ? `<pre class="ri-note-text wrap" id="ri-note-text" tabindex="0">${esc(n.content)}</pre>` : none('The source did not publish the text.')}
            ${variants.length ? section('Other versions with this filename', variants.map(v => `<button type="button" class="ti-row" data-ri-note="${esc(v.id)}"><span class="ti-row-main"><strong>${esc(v.filename)}</strong><small>${esc(v.preview)}</small></span><span class="ti-row-side hd-muted">${esc(v.sources.join(', '))}</span></button>`).join('')) : ''}
            ${n.references.length ? section('References', `<ul class="ca-points">${n.references.map(r => `<li>${link(r.url, r.title)}</li>`).join('')}</ul>`) : ''}` };
    }).then(modal => modal?.querySelector('#ri-wrap')?.addEventListener('change', event => modal.querySelector('#ri-note-text')?.classList.toggle('wrap', event.target.checked)));

    async function download(target) {
        const [kind, id] = [target.slice(0, 4), target.slice(5)];
        try {
            const { note } = await getNote(id);
            if (!note.content) return window.showNotification?.('The source did not publish the text.', 'warning');
            if (kind === 'copy') return window.showNotification?.(await copyText(note.content) ? 'Copied' : 'The text could not be copied', 'info');
            // Always a text file, so that opening it never runs an HTML or HTA note.
            const a = Object.assign(document.createElement('a'), { href: URL.createObjectURL(new Blob([note.content], { type: 'text/plain;charset=utf-8' })), download: `${note.filename.replace(/[^\w.() -]+/g, '_').replace(/\.txt$/i, '')}.txt` });
            a.click();
            setTimeout(() => URL.revokeObjectURL(a.href), 1000);
        } catch (error) { window.showNotification?.(error.message, 'error'); }
    }

    const inspectWallet = id => loadDialog('Wallet', () => post('crypto', { id }), ({ wallet: w }) => {
        toCase = () => ({ kind: 'observation', title: `${w.currency} wallet ${short(w.address)}`, source: (w.sources || []).join(', ') || 'Ransomware Intelligence', record_id: String(w.id), url: safeUrl(w.explorer) || '', collected_at: w.collected_at || '', snapshot: snapshot({ evidence_type: 'crypto_wallet', currency: w.currency, address: w.address, valid_format: w.valid, associated_groups: (w.groups || []).map(g => g.name), transactions: w.transactions, last_transaction: w.last_transaction, sources: w.sources || [], verification: 'Source-reported wallet association; does not prove wallet control' }) });
        return {
        heading: `${w.currency} wallet`, footer: `${button('Add to Case', 'add', 'data-ri-case')}${button('Prefill IOC Search', 'search', `data-ri-ioc="${esc(w.address)}"`)}${button('Copy address', 'content_copy', `data-ri-copy="${esc(w.address)}"`)}${safeUrl(w.explorer) ? `<a class="sigma-btn-secondary hd-small" href="${esc(w.explorer)}" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} Open blockchain explorer</a>` : ''}`, body: `
        ${section('Wallet', facts([['Address', `<span class="hd-mono ri-break">${esc(w.address)}</span>`], ['Network', `<span class="ri-country">${coin(w)}${esc(w.currency)}${w.symbol ? ` (${esc(w.symbol)})` : ''}</span>`], ['Address format', w.valid === true ? 'Valid for this network' : w.valid === false ? badge('medium', 'Not valid for this network') : muted('Not checked for this network')], ['Associated groups', noteGroups(w)], ['Label in source', esc(w.labels.join(', '))]]), 'A source associates this wallet with the group. That does not prove who controls it.')}
        ${section('Transactions', facts([['Transactions', w.transactions === null ? muted('Unavailable') : number(w.transactions)], ['Last transaction', w.last_transaction ? esc(stamp(w.last_transaction)) : muted('Unknown')], ['First transaction', muted('Not published by the source')], ['Amount reported by the source', w.amount === null ? muted('Unavailable') : `${number(w.amount)} ${esc(w.symbol)}${w.amount_usd ? ` ${muted(`about $${Math.round(w.amount_usd).toLocaleString()}`)}` : ''}`]]))}
        ${section('Sources', `${facts([['Collected by the source', w.collected_at ? esc(stamp(w.collected_at)) : muted('Unknown')], ['Checked by the source', w.checked_at ? esc(stamp(w.checked_at)) : muted('Unknown')], ['Reported by', esc(w.sources.join(', '))]])}<ul class="ca-points">${w.references.map(r => `<li>${r.note ? `<button type="button" class="ti-linkbtn" data-ri-note="${esc(r.note)}">${esc(r.title)}</button>` : link(r.url, r.title)}</li>`).join('')}</ul>`, 'Collection dates are not transaction dates.')}` };
    });

    // ---- Own notes ----
    const customId = id => String(id).replace(/^custom:/, '');
    async function noteForm(id = '') {
        let note = {};
        if (id) try { note = await getJson(`/api/ransomware-monitor/custom-notes/${encodeURIComponent(customId(id))}`); } catch (error) { return window.showNotification?.(error.message, 'error'); }
        const field = (name, label, { value = note[name] || '', type = 'text', required = false, hint = '', limit = 300 } = {}) => `<label>${esc(label)}${required ? ' (required)' : ''}<input type="${type}" name="${name}" class="hd-input" value="${esc(value)}" placeholder="${esc(hint)}" maxlength="${limit}" ${required ? 'required' : ''}></label>`;
        const modal = dialog({ title: id ? 'Edit Ransom Note' : 'Add Ransom Note', footer: `${id ? `<button type="button" class="sigma-btn-danger hd-small" data-ri-delete="${esc(id)}" data-ri-name="${esc(note.filename)}">${icon('delete')} Delete</button>` : ''}<button type="button" class="sigma-btn-secondary hd-small" data-modal-close>Cancel</button><button type="submit" form="ri-note-form" class="sigma-btn-primary hd-small">${icon('save')} Save</button>`,
            body: `<form id="ri-note-form" class="ri-form" novalidate><p class="hd-alert ri-form-error" role="alert" hidden></p>
                <div class="ri-form-grid">${field('group_name', 'Ransomware group', { required: true, value: note.group_name || note.group || '', hint: 'For example Akira' })}${field('filename', 'Filename', { required: true, hint: 'For example README.txt' })}${field('family', 'Family or variant')}${field('discovered_at', 'Discovered on', { type: 'date', value: id ? (note.discovered_at || '').slice(0, 10) : new Date().toISOString().slice(0, 10) })}</div>
                <label>Note text (required)<textarea name="note_content" class="hd-input hd-mono" rows="10" required spellcheck="false">${esc(note.note_content || note.note || '')}</textarea></label>
                <details class="hd-fold" ${id ? 'open' : ''}><summary>${icon('chevron_right', 'hd-fold-caret')}<strong>Contacts, demand and your notes</strong></summary><div class="ri-form-grid">${field('contact_email', 'Contact email')}${field('contact_onion', 'Negotiation site')}${field('contact_matrix', 'Matrix, Tox or Telegram')}${field('ransom_amount', 'Demand')}${field('crypto_wallet', 'Wallet address')}${field('tags', 'Tags, separated by commas', { value: Array.isArray(note.tags) ? note.tags.join(', ') : note.tags || '' })}</div>
                    <label>Your notes<textarea name="analyst_notes" class="hd-input" rows="3">${esc(note.analyst_notes || '')}</textarea></label></details></form>` });
        const form = modal.querySelector('form'), errorBox = modal.querySelector('.ri-form-error'), save = modal.querySelector('[type="submit"]');
        const fail = text => { errorBox.textContent = text; errorBox.hidden = false; errorBox.scrollIntoView({ block: 'nearest' }); };
        form.addEventListener('submit', async event => {
            event.preventDefault();
            if (save.disabled) return;
            const data = Object.fromEntries(new FormData(form));
            const missing = [['group_name', 'the ransomware group'], ['filename', 'the filename'], ['note_content', 'the note text']].find(([name]) => !data[name].trim());
            if (missing) { form.elements[missing[0]].focus(); return fail(`Enter ${missing[1]}.`); }
            save.disabled = true;
            try {
                const extension = (data.filename.match(/\.[a-z0-9]{1,8}$/i) || [note.extension || '.txt'])[0];
                await getJson(`/api/ransomware-monitor/custom-notes${id ? `/${encodeURIComponent(customId(id))}` : ''}`, { method: id ? 'PUT' : 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...data, extension }) });
                modal.mantisClose(true);
                window.showNotification?.('Ransom note saved', 'success');
                if (state.tab === 'ransom-notes') load();
            } catch (error) { save.disabled = false; fail(error.message); }
        });
    }
    async function deleteNote(id, name) {
        if (!await window.mantisConfirm({ title: 'Delete ransom note?', message: `"${name}" will be removed from your notes. This cannot be undone.`, confirmText: 'Delete', danger: true, icon: 'delete' })) return;
        try {
            await getJson(`/api/ransomware-monitor/custom-notes/${encodeURIComponent(customId(id))}`, { method: 'DELETE' });
            document.querySelector('.mantis-modal')?.mantisClose(true);
            window.showNotification?.('Ransom note deleted', 'success');
            load();
        } catch (error) { window.showNotification?.(error.message, 'error'); }
    }

    // Called by the sidebar, by links and by other modules.
    window.openRansomwareTab = tab => { state.tab = TABS[tab] ? tab : 'ransom-overview'; build(); state.data = null; toolbar(); load(); };
    /** Opens the victims that match a search. Without a search it opens the overview. */
    window.openRansomware = (query = '', tab = query ? 'ransom-victims' : 'ransom-overview') => {
        const target = TABS[tab] ? tab : 'ransom-overview';
        build();
        state.views[target] = { ...fresh(target), filters: query && HINTS[target] ? { q: query } : {} };
        document.querySelector(`.nav-item[data-tab="${target}"]`)?.click();
    };
})();

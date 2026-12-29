// AOF Intelligence: the Offensive AI Intelligence datasets (backend/offensive_ai_intel.py, backend/aof_intelligence.py).
(function () {
    const { escapeHtml: esc, icon, badge, formatDate, safeUrl, openModal, stateHtml, getJson, flag, country: countryHtml, countryOption, COUNTRY_SELECT, rankList, shareText: share, menuHtml, copyText, defangIoc } = window.MantisUtils;
    const $ = id => document.getElementById(id);
    const number = value => value === null || value === undefined ? '–' : Number(value).toLocaleString();
    const plural = (n, one, many = `${one}s`) => `${number(n)} ${Number(n) === 1 ? one : many}`;
    const TABS = { overview: ['Overview', 'grid_view'], frameworks: ['Frameworks', 'smart_toy'], infrastructure: ['Infrastructure', 'lan'], indicators: ['Indicators', 'fingerprint'], artifacts: ['Artifacts', 'layers'], detections: ['Detections', 'radar'], research: ['Research', 'article'] };
    const RANGES = { 7: 'Last 7 days', 30: 'Last 30 days', 90: 'Last 90 days', 0: 'All history' };
    const STATE = { ok: ['Up to date', 'valid'], stale: ['Outdated', 'medium'], failed: ['Failed', 'critical'], none: ['Not synchronized', 'neutral'] };
    const METRIC = { ips: 'unique addresses', activeHosts: 'active hosts', reportedHosts: 'reported hosts', indicators: 'indicators' };
    const TYPES = { ipv4: 'IPv4 address', ipv6: 'IPv6 address', domain: 'Domain', url: 'URL', 'user-agent': 'User agent', ja4: 'JA4 fingerprint', 'file-path': 'File path' };
    const typeName = t => TYPES[t] || `${t[0].toUpperCase()}${t.slice(1).replace(/-/g, ' ')}`;
    const state = { tab: 'overview', days: 30, data: null, series: '', request: 0, poll: 0, views: {}, pageRequest: 0, timer: 0 };
    const stamp = value => value ? formatDate(value) : 'Never';
    const muted = text => `<span class="hd-muted">${esc(text)}</span>`;
    const none = text => `<p class="hd-muted ri-none">${esc(text)}</p>`;
    const link = (url, text) => safeUrl(url) ? `<a class="tgm-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(text)} ${icon('open_in_new')}</a>` : esc(text);
    const panel = (title, body, note = '', cls = '', tab = '') => `<section class="sigma-panel ti-panel ${cls}"><div class="ti-panel-head"><h4>${esc(title)}</h4>${tab ? `<button type="button" class="ti-all" data-aof-tab="${tab}">View All ${icon('chevron_right')}</button>` : ''}</div>${note ? `<p class="hd-muted ri-note">${esc(note)}</p>` : ''}${body}</section>`;
    const plain = r => `<span title="${esc(r.name)}">${esc(r.name)}</span>`;
    const country = r => countryHtml(r.name, r.country_code);

    function build() {
        const pane = $('aof-intel-pane');
        if (pane.dataset.ready) return;
        pane.dataset.ready = '1';
        pane.innerHTML = `<header class="page-header"><div class="page-header-main"><div class="page-header-title-row">${icon('smart_toy', 'page-header-icon')}<h1 class="page-header-title">Agentic Offensive Framework Intelligence</h1></div>
                <p class="page-header-description">Explore offensive AI frameworks, published threat research, infrastructure trends, incident indicators, artifacts and defensive detection coverage.</p></div>
                <div class="page-header-actions"><select id="aof-range" class="sigma-filter-select" aria-label="History shown">${Object.entries(RANGES).sort((a, b) => (a[0] === '0') - (b[0] === '0')).map(([v, t]) => `<option value="${v}">${t}</option>`).join('')}</select>
                    <button type="button" id="aof-sync" class="sigma-btn-secondary">${icon('sync')} Synchronize</button></div></header>
            <div class="sigma-header-nav ti-nav"><div class="mantis-tabs sigma-nav-tabs">${Object.entries(TABS).map(([id, [label, glyph]]) => `<button type="button" class="sigma-nav-tab" data-aof-tab="${id}">${icon(glyph)} <span>${label}</span></button>`).join('')}</div>
                <button type="button" id="aof-health" class="ti-health" aria-expanded="false" aria-controls="aof-sources" hidden></button></div>
            <div class="sigma-content-area"><div id="aof-sources" class="sigma-panel ri-sources" hidden></div><div id="aof-toolbar"></div><div id="aof-content"></div>
                <div id="aof-pager" class="sigma-pagination-bar tgm-pager" style="display: none;"><span class="sigma-pagination-info"></span><label class="ri-size">Rows <select id="aof-size" class="sigma-filter-select">${[25, 50, 100].map(n => `<option>${n}</option>`).join('')}</select></label><div class="sigma-pagination-controls"></div></div><div id="aof-below"></div></div>`;
        $('aof-range').value = String(state.days);
        $('aof-range').addEventListener('change', event => { state.days = Number(event.target.value); load(); });
        $('aof-sync').addEventListener('click', sync);
        $('aof-health').addEventListener('click', () => { const box = $('aof-sources'); box.hidden = !box.hidden; $('aof-health').setAttribute('aria-expanded', String(!box.hidden)); });
        $('aof-size').addEventListener('change', event => { view().size = Number(event.target.value); view().page = 1; loadPage(); });
        pane.addEventListener('click', onClick);
        pane.addEventListener('change', event => {
            const field = event.target.dataset.aofFilter;
            if (event.target.id === 'aof-series') { state.series = event.target.value; drawTrend(); }
            else if (field && field !== 'q') setFilter(field, event.target.value);
        });
        pane.addEventListener('input', event => {
            if (event.target.dataset.aofFilter !== 'q') return;
            clearTimeout(state.timer);
            const tab = state.tab;
            state.timer = setTimeout(() => { if (tab === state.tab) setFilter('q', event.target.value.trim()); }, 350);
        });
        pane.addEventListener('submit', event => { if (event.target.id === 'aof-check') { event.preventDefault(); checkAddresses(); } });
    }

    // ---- Loading ----
    const visible = () => $('aof-intel-pane').style.display !== 'none';
    /** On a Team Server the data is shared, so only an administrator starts an update. */
    const canSync = () => !window.MantisAuth?.getUser?.() || window.MantisAuth.isAdmin();
    async function load() {
        const request = ++state.request;
        if (state.tab !== 'overview') render();
        else if (!state.data) $('aof-content').innerHTML = stateHtml('loading', 'Loading saved intelligence');
        try {
            const data = await getJson(`/api/aof-intelligence/overview?days=${state.days}`);
            if (request !== state.request) return;
            if (state.data && state.data.last_success !== data.last_success) Object.values(state.views).forEach(v => { v.data = null; });
            state.data = data;
            $('aof-sync').hidden = !canSync();
            health();
            if (state.tab === 'overview') render();
            if (data.syncing) watch();
            else if (canSync() && (data.status === 'Not synchronized' || data.datasets.some(x => !x.last_attempt))) sync();  // a new installation, or a dataset that an update has added
        } catch (error) {
            if (request !== state.request) return;
            state.data = null;
            if (state.tab !== 'overview') return;
            $('aof-content').innerHTML = stateHtml('error', 'AOF intelligence could not be loaded', error.message);
        }
    }
    function busy(on) { $('aof-sync').disabled = on; $('aof-sync').hidden = !canSync(); $('aof-sync').innerHTML = on ? `${icon('progress_activity', 'mantis-spin')} Synchronizing` : `${icon('sync')} Synchronize`; }
    async function sync() {
        if (!canSync()) return;
        busy(true);
        if (state.data?.status === 'Not synchronized') $('aof-content').innerHTML = stateHtml('loading', 'Synchronizing for the first time', 'This takes up to a minute. The data is then saved in MANTIS.');
        try {
            const { result } = await getJson('/api/feeds/offensive-ai-intel/refresh?force=true', { method: 'POST' });
            if (result.syncing) return watch();
            if (!result.ok) window.showNotification?.(`Synchronization failed. ${result.reason || ''}`, 'error');
            else if (result.failed?.length) window.showNotification?.(`Not updated: ${result.failed.join(', ')}`, 'warning');
            else window.showNotification?.(result.unchanged ? 'Already up to date' : 'Synchronization finished', 'success');
        } catch (error) { window.showNotification?.(error.message, 'error'); }
        busy(false);
        finish();
    }
    /** After a sync the page is drawn even when nothing was saved, and does not start another one. */
    async function finish() {
        Object.values(state.views).forEach(v => { v.data = null; });
        try { state.data = await getJson(`/api/aof-intelligence/overview?days=${state.days}`); health(); render(); } catch (error) { $('aof-content').innerHTML = stateHtml('error', 'AOF intelligence could not be loaded', error.message); }
    }
    function watch() {
        busy(true);
        clearTimeout(state.poll);
        state.poll = setTimeout(async () => {
            if (!visible()) return busy(false);
            const status = await getJson('/api/aof-intelligence/status').catch(() => null);
            if (!status || status.syncing) return watch();
            busy(false);
            finish();
        }, 2500);
    }
    function health() {
        const d = state.data, good = d.status === 'Up to date', tone = good ? 'ti-ok' : d.status === 'Not synchronized' || d.syncing ? '' : 'ti-warn';
        $('aof-health').hidden = false;
        $('aof-health').innerHTML = `${icon(good ? 'check_circle' : d.syncing ? 'sync' : 'error', tone)} ${esc(d.status)} ${icon('keyboard_arrow_down')}`;
        $('aof-health').title = `Last successful synchronization: ${stamp(d.last_success)}`;
        $('aof-sources').innerHTML = `<p class="hd-muted">${link(d.provider.website, d.provider.name)}, ${link(d.provider.api_docs, 'API documentation')}, ${link(d.provider.license_url, `${d.provider.license} license`)}. Synchronized once a day. Last success ${esc(stamp(d.last_success))}, last attempt ${esc(stamp(d.last_attempt))}.</p>
            ${d.datasets.map(s => `<div class="ri-source"><strong class="aof-dataset">${esc(s.name)}</strong>${badge(STATE[s.state][1], STATE[s.state][0])}<span>${plural(s.records, 'record')}</span><span>${s.last_success ? `Synchronized ${esc(stamp(s.last_success))}` : 'Never synchronized'}</span>${s.error ? `<span>${esc(s.error)}${s.records ? ' Saved data is shown.' : ''}</span>` : ''}</div>`).join('')}`;
    }

    // ---- Overview ----
    function render() {
        document.querySelectorAll('#aof-intel-pane .sigma-nav-tab').forEach(b => { const on = b.dataset.aofTab === state.tab; b.classList.toggle('active', on); b.setAttribute('aria-pressed', String(on)); });
        window.dispatchEvent(new Event('mantis:subtab'));
        const box = $('aof-content'), d = state.data;
        $('aof-range').hidden = state.tab !== 'overview';
        if (state.tab !== 'overview') return loadPage(true);
        state.shown = 'overview';
        clearPage();
        box.removeAttribute('aria-busy');
        if (!d) { box.innerHTML = stateHtml('loading', 'Loading saved intelligence'); return load(); }
        if (!d.infrastructure && !d.incidents && !d.artifacts && !d.detections && !d.research) {
            const reason = d.datasets.find(s => s.error)?.error;
            box.innerHTML = stateHtml(reason ? 'error' : 'empty', reason ? 'Synchronization failed' : 'No intelligence is saved yet', reason || (canSync() ? 'Synchronize the provider to load its datasets.' : 'An administrator can synchronize the provider.'), !canSync() ? '' : `<button type="button" id="aof-first-sync" class="sigma-btn-primary">${icon('sync')} Synchronize</button>`);
            return;
        }
        const i = d.infrastructure, c = i?.coverage, n = d.incidents, a = d.artifacts, r = d.detections;
        const card = (label, key, tab, note) => { const m = d.metrics[key], diff = m.previous === null || m.value === null ? null : m.value - m.previous; return `<button type="button" class="sigma-stat-card" data-aof-tab="${tab}"><span class="info"><h4 class="aof-kpi">${icon(tab === 'infrastructure' && key === 'countries' ? 'public' : TABS[tab][1])} ${label}</h4><p class="number">${number(m.value)}</p><small>${m.value === null ? 'Not synchronized' : diff === null ? note : `${diff > 0 ? '+' : ''}${number(diff)} since ${esc(formatDate(d.compared_with))}`}</small></span></button>`; };
        const missing = name => none(`${name} have not been synchronized.`);
        box.innerHTML = `<div class="sigma-stats-grid ti-kpis ri-kpis" style="--ri-cards:6">${card('Tracked Frameworks', 'frameworks', 'frameworks', 'Named by at least one source')}${card('Observed IPs', 'ips', 'infrastructure', 'Unique addresses')}${card('Incident-linked IOCs', 'incidents', 'indicators', n ? `From ${plural(n.reports, 'report')}` : '')}${card('Represented Countries', 'countries', 'infrastructure', 'By network registration')}${card('Indexed Artifacts', 'artifacts', 'artifacts', a ? plural(a.types.length, 'type') : '')}${card('Detection Rules', 'rules', 'detections', r ? `From ${plural(r.repositories.length, 'repository', 'repositories')}` : '')}</div>
            <p class="hd-alert">${icon('info')} <span>A framework match describes software that was observed at an address. It does not establish malicious activity, compromise, ownership or attribution.</span></p>
            <section class="sigma-panel dc-panel"><div class="ti-panel-head"><h4>Observations over time</h4><select id="aof-series" class="sigma-filter-select" aria-label="Source of the history"></select></div><p class="hd-muted ri-note" id="aof-trend-note"></p><div class="dc-chart dc-tall" id="aof-trend"></div></section>
            ${i ? `<div class="ri-two ri-wide-left">${panel('Observed addresses by country', '<div id="aof-map"></div>', `Country in which the network is registered${i.country_basis ? `, from ${i.country_basis}` : ''}. It does not show where an operator is.`)}
                ${panel('Top countries', rankList(i.countries.slice(0, 10), { name: country, attrs: x => `data-aof-country="${esc(x.country_code)}"`, denominator: c.country }), `Share of ${number(c.country)} addresses with a known country`)}</div>
            <div class="ri-two">${panel('Framework distribution', rankList(i.frameworks.slice(0, 10), { name: plain, attrs: x => `data-aof-framework="${esc(x.key)}"`, denominator: i.total }), `${plural(i.frameworks.length, 'framework')} in the infrastructure data. ${number(c.several_frameworks)} addresses match more than one, so shares do not add up to 100%.`)}
                ${panel('Top networks', rankList(i.networks, { name: x => `<span title="AS${esc(x.asn)} ${esc(x.name)}">AS${esc(x.asn)} ${esc(x.name)}</span>`, denominator: c.network }), `Share of ${number(c.network)} addresses with a known network`)}</div>
            <div class="ri-two">${panel('Source contribution', rankList(i.sources, { name: x => `<span title="${esc(x.name)}">${esc(x.name)}</span>`, denominator: i.total }), `${number(c.several_sources)} addresses are reported by more than one source. ${d.credit}`)}
                ${panel('Metadata coverage', rankList([['Country', c.country, i.total], ['Network (ASN)', c.network, i.total], ['Framework', c.framework, i.total], ['Source attribution', c.source, i.total], ...(n ? [['Research reference', n.with_report, n.total]] : [])].map(([name, count, total]) => ({ name, count, total })), { name: x => `<span>${esc(x.name)}</span>`, share: x => share(x.count, x.total), width: x => x.count / x.total }), `Of ${number(i.total)} observed addresses${n ? `. Research reference: of ${number(n.total)} incident indicators` : ''}`)}</div>` : missing('Infrastructure observations')}
            <div class="ri-two">${panel('Incident intelligence', n ? `<div class="ti-facts">${n.types.map(t => `<span><strong>${number(t.count)}</strong>${esc(typeName(t.name))}</span>`).join('')}<span><strong>${number(n.reports)}</strong>Reports</span></div>${n.recent.map(x => `<div class="ti-row"><span class="ti-row-main"><strong><button type="button" class="ti-linkbtn hd-mono" data-aof-indicator="${esc(x.id)}">${esc(x.indicator)}</button></strong><small>${esc(x.title || x.campaign || 'Published report')}</small></span><span class="ti-row-side hd-muted">${x.url ? link(x.url, x.publisher || 'Report') : ''}</span></div>`).join('')}` : missing('Incident indicators'), 'Indicators from published incident reports. They are kept apart from the framework observations above.', '', 'indicators')}
                ${panel('Artifact types', a ? rankList(a.types.slice(0, 10), { name: x => `<span>${esc(typeName(x.name))}</span>`, attrs: x => go('artifacts', { type: x.name }), denominator: a.total }) : missing('Artifacts'), a ? `${number(a.total)} traces of ${plural(a.frameworks, 'framework')}` : '', '', 'artifacts')}</div>
            ${panel('Detection coverage', r ? `<div class="ri-three"><div><h5>Rule formats</h5>${rankList(r.formats.slice(0, 8), { name: plain, attrs: x => go('detections', { format: x.name }), denominator: r.total })}</div><div><h5>Frameworks with most rules</h5>${rankList(r.frameworks.slice(0, 8), { name: plain, attrs: x => `data-aof-framework="${esc(x.key)}"`, denominator: r.total })}</div>
                <div><h5>Repositories</h5>${r.repositories.map(x => `<div class="ti-row"><span class="ti-row-main"><strong>${link(x.url, x.name)}</strong><small>${esc(x.license || 'License not stated')}</small></span><span class="ti-row-side">${number(x.count)}</span></div>`).join('')}<div class="hd-action-row aof-links">${[['sigma-rules', 'SIGMA'], ['yara-explorer', 'YARA'], ['hunting-library', 'Hunting Library']].map(([tab, label]) => `<button type="button" class="sigma-btn-secondary hd-small" data-aof-open="${tab}">${label}</button>`).join('')}</div></div></div>` : missing('Detection rules'), r ? `References to published rules for ${plural(r.framework_count, 'tracked framework')}. ${r.retired ? `${plural(r.retired, 'rule')} ${r.retired === 1 ? 'is' : 'are'} retired. ` : ''}MANTIS does not deploy or run them.` : '', 'aof-wide', 'detections')}
            ${panel('Recent research', d.research ? `<div class="aof-cards">${d.research.recent.map(x => `<button type="button" class="aof-card" data-aof-article="${esc(x.id)}"><span class="ca-thumb">${x.thumbnail ? `<img src="${esc(x.thumbnail)}" alt="" loading="lazy" referrerpolicy="no-referrer">` : icon('article')}</span><strong>${esc(x.title)}</strong><small>${esc([x.publisher, x.date && formatDate(x.date)].filter(Boolean).join(', '))}</small></button>`).join('')}</div>` : missing('Research articles'), d.research ? `${number(d.research.total)} published articles are indexed` : '', 'aof-wide', 'research')}`;
        images(box);
        if (i) window.MantisCharts.worldMap($('aof-map'), { rows: i.countries, noun: 'addresses', total: c.country, emptyNote: 'No address observed', onSelect: inspectCountry });
        const several = d.trend.filter(t => t.points.length);
        if (!d.trend.some(t => t.id === state.series)) state.series = (several[0] || d.trend[0])?.id || '';
        $('aof-series').innerHTML = d.trend.map(t => `<option value="${esc(t.id)}" ${t.id === state.series ? 'selected' : ''}>${esc(t.name)}</option>`).join('');
        $('aof-series').hidden = !d.trend.length;
        drawTrend();
    }
    function drawTrend() {
        const t = state.data.trend.find(x => x.id === state.series), chart = $('aof-trend'), note = $('aof-trend-note');
        const text = 'Historical trends will become available as daily intelligence snapshots are collected.';
        chart.classList.toggle('dc-short', t?.points.length === 1);
        chart.classList.toggle('dc-tall', t?.points.length !== 1);
        note.textContent = '';
        if (!t) return window.MantisCharts.empty(chart, 'No history yet', text);
        const day = value => window.MantisCharts.dateLabel(value, true), unit = METRIC[t.metric], points = t.points;
        if (!points.length) return window.MantisCharts.empty(chart, 'No snapshot in this period', `The latest snapshot of this source is from ${day(t.latest.day)}, with ${number(t.latest.value)} ${unit}.`);
        const days = window.MantisCharts.dayRange(points[0].day, points[points.length - 1].day), values = new Map(points.map(p => [p.day, p.value]));
        const about = t.id === 'mantis' ? 'Unique addresses by the date the source published. A change between days is a change in the data, not a number of attacks.' : `History published by this source. Its ${unit} cannot be added to those of other sources.`;
        note.textContent = points.length === 1 ? `One snapshot: ${number(points[0].value)} ${unit} on ${day(points[0].day)}. ${text}`
            : `${about}${days.length > points.length ? ' Dots are saved snapshots. A dashed line crosses days without one.' : ''}`;
        window.MantisCharts.line(chart, { labels: days, gaps: true, datasets: [{ label: `${unit[0].toUpperCase()}${unit.slice(1)}`, data: days.map(x => values.has(x) ? values.get(x) : null) }] });
    }
    async function inspectCountry(code) {
        if (state.tab === 'infrastructure') return setFilter('country', code);
        const known = state.data.infrastructure.countries.find(x => x.country_code === code);
        const modal = dialog({ title: known?.name || code, tag: flag(code), body: stateHtml('loading', 'Loading') });
        try {
            const d = await getJson(`/api/aof-intelligence/overview?country=${encodeURIComponent(code)}`);
            if (!modal.isConnected) return;
            const list = (title, rows, name, attrs) => `<section class="ri-section"><h4>${title}</h4>${rows.length ? rankList(rows.slice(0, 10), { name, attrs, denominator: d.total }) : none('Unknown')}</section>`;
            modal.querySelector('.mantis-modal-body').innerHTML = `<p class="hd-muted ri-note">${plural(d.total, 'observed address', 'observed addresses')} in networks registered in this country, ${share(d.total, state.data.infrastructure.coverage.country)} of all with a known country. This does not show where an operator is.</p>
                <div class="ri-two">${list('Frameworks', d.frameworks, plain, x => `data-aof-framework="${esc(x.key)}"`)}${list('Networks', d.networks, x => `<span title="${esc(x.name)}">AS${esc(x.asn)} ${esc(x.name)}</span>`)}</div>${list('Sources', d.sources, plain)}`;
        } catch (error) { if (modal.isConnected) modal.querySelector('.mantis-modal-body').innerHTML = stateHtml('error', 'The country could not be loaded', error.message); }
    }

    // ---- Pages ----
    const DEFAULT_SORT = { frameworks: 'ips_desc', infrastructure: 'count_desc', indicators: 'date_desc', artifacts: 'references_desc', detections: 'title_asc', research: 'date_desc', actors: 'first_desc' };
    const NOUN = { frameworks: 'frameworks', infrastructure: 'networks', indicators: 'indicators', artifacts: 'artifacts', detections: 'rules', research: 'articles', actors: 'threat actors' };
    const HINTS = { frameworks: 'Search framework, alias or description', infrastructure: 'Search network name or ASN', indicators: 'Search indicator, campaign, report or network', artifacts: 'Search artifact value or framework', detections: 'Search rule title, description or framework', research: 'Search title, publisher, topic, actor or sector', actors: 'Search threat actor, alias or service' };
    const EVIDENCE = { observed: 'Observed', reported: 'Reported', research: 'Research', poc: 'Proof of concept', unverified: 'Unverified' };
    const ORIGIN = { feed: 'Provider feed', report: 'Published report', rule: 'Detection rule', query: 'Search query' };
    const words = text => text ? `${text[0].toUpperCase()}${text.slice(1).replace(/-/g, ' ')}` : '';
    const button = (label, glyph, attrs, kind = 'secondary') => `<button type="button" class="sigma-btn-${kind} hd-small" ${attrs}>${icon(glyph)} ${esc(label)}</button>`;
    const item = (label, glyph, attrs) => `<button type="button" ${attrs}>${icon(glyph)} ${esc(label)}</button>`;
    const go = (tab, filters) => `data-aof-go="${esc(JSON.stringify({ tab, filters }))}"`;
    const fresh = tab => ({ filters: {}, page: 1, size: 25, sort: DEFAULT_SORT[tab], data: null, key: '' });
    /** Research has two lists: articles and threat actors. */
    const pageId = () => state.tab === 'research' && state.people ? 'actors' : state.tab;
    const view = () => state.views[pageId()] ||= fresh(pageId());
    const splitSort = sort => { const i = sort.lastIndexOf('_'); return [sort.slice(0, i), sort.slice(i + 1)]; };
    const facts = rows => `<dl class="hd-meta-list">${rows.filter(r => r[1]).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`;
    const section = (title, body, note = '') => `<section class="ri-section"><h4>${esc(title)}</h4>${note ? `<p class="hd-muted ri-note">${esc(note)}</p>` : ''}${body}</section>`;
    const names = (rows, empty = 'Not stated') => rows.length ? `<span class="aof-names">${rows.map(f => `<button type="button" class="ti-linkbtn" data-aof-framework="${esc(f.key)}">${esc(f.name)}</button>`).join('')}</span>` : muted(empty);
    const count = value => value === null ? muted('Unavailable') : value ? number(value) : muted('0');
    const images = box => box.querySelectorAll('.aof-card img').forEach(img => img.addEventListener('error', () => { img.outerHTML = icon('article'); }, { once: true }));
    const thumb = a => `<span class="ca-thumb">${safeUrl(a.thumbnail) ? `<img src="${esc(a.thumbnail)}" alt="" loading="lazy" referrerpolicy="no-referrer">` : icon('article')}</span>`;
    const query = v => new URLSearchParams({ ...v.filters, sort: v.sort, page: v.page, page_size: v.size }).toString();

    function dialog(options) {
        const modal = openModal(options);
        modal.classList.add('mantis-modal-wide');
        modal.addEventListener('click', onClick);
        return modal;
    }
    /** Opens at once with a loading state. A dialog that was closed meanwhile stays closed. */
    async function loadDialog(title, path, draw) {
        const modal = dialog({ title, body: stateHtml('loading', 'Loading'), footer: '<span></span>' });
        try {
            const data = await getJson(`/api/aof-intelligence/${path}`);
            if (!modal.isConnected) return;
            const { heading, body, footer = '' } = draw(data);
            modal.querySelector('h3').textContent = heading;
            modal.querySelector('.mantis-modal-box').setAttribute('aria-label', heading);
            modal.querySelector('.mantis-modal-body').innerHTML = body;
            modal.querySelector('.sigma-modal-footer').innerHTML = footer;
            modal.querySelector('.sigma-modal-footer').hidden = !footer;
            images(modal);
            return { modal, data };
        } catch (error) { if (modal.isConnected) modal.querySelector('.mantis-modal-body').innerHTML = stateHtml('error', `${title} could not be loaded`, error.message); }
    }
    /** Opens a tab. Filters replace what was chosen there before. */
    function open(tab, filters) {
        document.querySelector('.mantis-modal')?.mantisClose(true);
        state.people = false;
        if (filters) state.views[tab] = { ...fresh(tab), filters };
        const pane = $('aof-intel-pane');
        if (state.tab !== tab) pane.scrollTo?.({ top: 0 });
        state.tab = tab;
        render();
    }
    function setFilter(field, value) {
        const v = view();
        if (value) v.filters[field] = value; else delete v.filters[field];
        v.page = 1;
        loadPage();
    }
    async function onClick(event) {
        const el = event.target.closest('button');
        if (!el) return;
        const d = el.dataset;
        if (el.id === 'aof-first-sync') return sync();
        if (d.aofTab) return open(d.aofTab);
        if (d.aofGo) { const { tab, filters } = JSON.parse(d.aofGo); return open(tab, filters); }
        if (d.aofOpen) { document.querySelector('.mantis-modal')?.mantisClose(true); return document.querySelector(`.nav-item[data-tab="${d.aofOpen}"]`)?.click(); }
        if (d.aofCountry) return inspectCountry(d.aofCountry);
        if (d.aofNetwork) return setFilter('network', d.aofNetwork);
        if (d.aofFramework) return inspectFramework(d.aofFramework);
        if (d.aofIndicator) return inspectIndicator(d.aofIndicator);
        if (d.aofRule) return inspectRule(d.aofRule);
        if (d.aofArticle) return inspectArticle(d.aofArticle);
        if (d.aofActor) return inspectActor(d.aofActor);
        if (d.aofArtifact) return inspectArtifact(view().data.rows.find(a => String(a.id) === d.aofArtifact));
        if (d.aofPeople !== undefined) { state.people = d.aofPeople === '1'; return loadPage(true); }
        if (d.aofClear !== undefined) { Object.assign(view(), { filters: {}, page: 1 }); $('aof-toolbar').innerHTML = ''; return loadPage(); }
        if (d.aofSort) { const v = view(), [name, dir] = splitSort(v.sort); v.sort = `${d.aofSort}_${name === d.aofSort ? (dir === 'desc' ? 'asc' : 'desc') : d.aofFirst}`; v.page = 1; return loadPage(); }
        if (d.aofCopy !== undefined) return window.showNotification?.(await copyText(d.aofCopy) ? 'Copied' : 'The text could not be copied', 'info');
        if (d.aofSearch) return searchIoc(d.aofSearch, d.aofKind);
        if (d.aofCase) return addToCase(d.aofCase, d.aofCaseKind);
        if (d.aofCti) { document.querySelector('.mantis-modal')?.mantisClose(true); return window.ctiOpenArticle?.(d.aofCti); }
        if (d.aofExport !== undefined) return exportCsv();
    }

    function clearPage() { $('aof-toolbar').innerHTML = ''; $('aof-below').innerHTML = ''; $('aof-pager').style.display = 'none'; }
    async function loadPage(cached = false) {
        const page = pageId(), v = view(), box = $('aof-content'), key = query(v), request = ++state.pageRequest;
        if (state.shown !== page) { state.shown = page; clearPage(); box.innerHTML = ''; }
        const draw = data => { toolbar(page, data); RENDER[page](data); pager(data); };
        if (cached && v.data && v.key === key) { box.removeAttribute('aria-busy'); return draw(v.data); }
        if (box.innerHTML && v.data) box.setAttribute('aria-busy', 'true'); else box.innerHTML = stateHtml('loading', `Loading ${NOUN[page]}`);
        try {
            const data = await getJson(`/api/aof-intelligence/${page}?${key}`);
            v.data = data; v.key = key;
            if (request !== state.pageRequest || state.tab === 'overview') return;
            if (data.pagination) v.page = data.pagination.page;
            draw(data);
        } catch (error) {
            if (request !== state.pageRequest || state.tab === 'overview') return;
            v.data = null;
            clearPage();
            box.innerHTML = stateHtml('error', `${words(NOUN[page])} could not be loaded`, error.message, button('Try again', 'refresh', `data-aof-tab="${state.tab}"`));
        } finally { if (request === state.pageRequest) box.removeAttribute('aria-busy'); }
    }
    function pager(data) {
        const p = data.pagination, bar = $('aof-pager');
        if (!data.available || !p || !p.total) { bar.style.display = 'none'; return; }
        window.renderPager(bar, { page: p.page, pageSize: p.page_size, total: p.total, noun: NOUN[pageId()], onGo: page => { view().page = page; loadPage(); $(state.tab === 'infrastructure' ? 'aof-networks' : 'aof-content').scrollIntoView({ block: 'start' }); } });
        $('aof-size').value = String(view().size);
    }

    // ---- Filters ----
    const pick = (field, label, all, rows, name = r => r.label) => {
        const chosen = view().filters[field] || '', list = !chosen || rows.some(r => String(r.value).toLowerCase() === String(chosen).toLowerCase()) ? rows : [{ value: chosen, label: chosen }, ...rows];
        return `<select class="sigma-filter-select${field === 'country' ? ' country-select' : ''}" data-aof-filter="${field}" aria-label="${esc(label)}">${field === 'country' ? COUNTRY_SELECT : ''}<option value="">${esc(all)}</option>${list.map(r => `<option value="${esc(r.value)}" ${String(r.value).toLowerCase() === String(chosen).toLowerCase() ? 'selected' : ''}>${(field === 'country' ? countryOption : esc)(name(r))}${r.count === undefined ? '' : ` (${number(r.count)})`}</option>`).join('')}</select>`;
    };
    const FILTERS = {
        frameworks: f => pick('category', 'Category', 'All categories', f.categories) + pick('access', 'Access', 'All access types', f.access) + pick('evidence', 'Available intelligence', 'Any intelligence', [['infrastructure', 'With observed infrastructure'], ['incidents', 'With incident indicators'], ['artifacts', 'With artifacts'], ['detections', 'With detection rules'], ['research', 'With research']].map(([value, label]) => ({ value, label }))),
        infrastructure: f => pick('framework', 'Framework', 'All frameworks', f.frameworks) + pick('country', 'Country', 'All countries', f.countries) + pick('source', 'Source', 'All sources', f.sources),
        indicators: f => pick('type', 'Type', 'All types', f.types, r => typeName(r.value)) + pick('framework', 'Framework in the linked report', 'All frameworks', f.frameworks) + pick('publisher', 'Publisher', 'All publishers', f.publishers),
        artifacts: f => pick('type', 'Type', 'All types', f.types, r => typeName(r.value)) + pick('framework', 'Framework', 'All frameworks', f.frameworks) + pick('origin', 'Origin', 'All origins', f.origins, r => ORIGIN[r.value] || words(r.value)),
        detections: f => pick('format', 'Rule format', 'All formats', f.formats) + pick('family', 'Framework', 'All frameworks', f.families) + pick('platform', 'Platform', 'All platforms', f.platforms) + pick('repository', 'Repository', 'All repositories', f.repositories) + pick('state', 'Rule state', 'All rule states', f.states),
        research: f => pick('category', 'AI involvement', 'All categories', f.categories, r => words(r.value)) + pick('evidence', 'Evidence type', 'All evidence types', f.evidence, r => EVIDENCE[r.value] || words(r.value)) + pick('framework', 'Framework', 'All frameworks', f.frameworks) + pick('actor', 'Threat actor', 'All threat actors', f.actors) + pick('country', 'Affected country', 'All affected countries', f.countries) + pick('days', 'Published', 'Any date', [[30, 'Last 30 days'], [90, 'Last 90 days'], [365, 'Last year']].map(([value, label]) => ({ value, label }))),
        actors: f => pick('type', 'Type', 'All types', f.types, r => words(r.value)),
    };
    function toolbar(page, data) {
        const box = $('aof-toolbar'), v = view();
        if (!data.available) { box.innerHTML = ''; return; }
        const old = box.querySelector('[data-aof-filter="q"]'), typing = old && document.activeElement === old, text = typing ? old.value : v.filters.q || '';
        const lists = state.tab === 'research' ? `<div class="mantis-tabs ti-switch ri-units" role="group" aria-label="List">${[['0', 'Articles'], ['1', 'Threat actors']].map(([value, label]) => `<button type="button" class="${(value === '1') === !!state.people ? 'active' : ''}" aria-pressed="${(value === '1') === !!state.people}" data-aof-people="${value}">${label}</button>`).join('')}</div>` : '';
        box.innerHTML = `<div class="tgm-toolbar">${lists}<div class="sigma-search-wrap">${icon('search')}<input type="text" class="sigma-search-input" data-aof-filter="q" placeholder="${esc(HINTS[page])}" aria-label="${esc(HINTS[page])}" value="${esc(text)}"></div>${FILTERS[page](data.facets)}${Object.keys(v.filters).length ? button('Clear filters', 'close', 'data-aof-clear') : ''}${['indicators', 'artifacts'].includes(page) ? button('Export CSV', 'download', 'data-aof-export') : ''}</div>`;
        if (typing) { const input = box.querySelector('[data-aof-filter="q"]'); input.focus(); input.setSelectionRange(text.length, text.length); }
    }

    // ---- Lists ----
    const head = columns => { const [current, dir] = splitSort(view().sort); return `<thead><tr>${columns.map(([label, sort, cls = '', first = 'desc']) => sort ? `<th class="${cls}" aria-sort="${current === sort ? (dir === 'desc' ? 'descending' : 'ascending') : 'none'}"><button type="button" class="ri-sort ${current === sort ? 'active' : ''}" data-aof-sort="${sort}" data-aof-first="${first}">${esc(label)}${icon(current === sort && dir === 'asc' ? 'arrow_upward' : 'arrow_downward')}</button></th>` : `<th class="${cls}">${esc(label)}</th>`).join('')}</tr></thead>`; };
    const table = (columns, rows, cls = '') => `<div class="hd-table-wrap"><table class="hd-table ri-table ${cls}">${head(columns)}<tbody>${rows.join('')}</tbody></table></div>`;
    const actions = (main, items = '') => `<td><div class="sgm-row-actions">${main}${items ? menuHtml(items) : ''}</div></td>`;
    const note = text => `<p class="hd-muted ri-note">${text}</p>`;
    /** Nothing saved, nothing found, or the list. */
    function list(data, text, html) {
        $('aof-content').innerHTML = !data.available ? stateHtml('empty', `No ${NOUN[pageId()]} are saved`, 'This dataset has not been synchronized. The source status shows the reason.', canSync() ? button('Synchronize', 'sync', 'id="aof-first-sync"', 'primary') : '')
            : note(text) + (data.rows.length ? html() : stateHtml('search', `No ${NOUN[pageId()]} match`, 'Change or clear the filters.'));
        images($('aof-content'));
    }
    const RENDER = {
        frameworks: d => list(d, `${number(d.total)} frameworks: ${number(d.documented)} documented by the provider and ${number(d.total - d.documented)} known only from infrastructure data. A framework is software. Its use does not establish malicious activity.`, () => table([['Framework', 'name', '', 'asc'], ['Category', 'category', '', 'asc'], ['Observed IPs', 'ips', 'hd-num'], ['Incident IOCs', 'incidents', 'hd-num'], ['Artifacts', 'artifacts', 'hd-num'], ['Rules', 'rules', 'hd-num'], ['Research', 'reports', 'hd-num'], ['Actions']], d.rows.map(f => `<tr>
            <td><button type="button" class="ti-linkbtn" data-aof-framework="${esc(f.key)}">${esc(f.name)}</button></td><td>${f.category ? esc(f.category) : muted('Not documented')}</td>${['ips', 'incidents', 'artifacts', 'rules', 'reports'].map(k => `<td class="hd-num">${count(f[k])}</td>`).join('')}
            ${actions(button('Inspect', 'visibility', `data-aof-framework="${esc(f.key)}"`), pivots(f) + item('Copy name', 'content_copy', `data-aof-copy="${esc(f.name)}"`))}</tr>`))),
        indicators: d => list(d, `${d.article ? `Indicators linked to ${esc(d.article.title)}. ` : ''}${number(d.total)} indicators from ${plural(d.reports, 'published report')}. Frameworks are those of the linked report. An indicator can be outdated or shared, so check it before you act on it.`, () => table([['Indicator', 'indicator', '', 'asc'], ['Type', 'type', '', 'asc'], ['Report'], ['Publisher', 'publisher', '', 'asc'], ['Frameworks'], ['Added', 'date'], ['Actions']], d.rows.map(r => `<tr>
            <td><button type="button" class="ti-linkbtn hd-mono" data-aof-indicator="${esc(r.id)}">${esc(r.indicator)}</button></td><td><span class="ri-date">${esc(typeName(r.type))}</span></td><td><span class="aof-value">${r.article_title ? esc(r.article_title) : muted('Not linked')}</span></td><td>${esc(r.publisher)}</td><td>${names(r.frameworks)}</td><td><span class="ri-date">${r.date_added ? esc(formatDate(r.date_added)) : muted('Unknown')}</span></td>
            ${actions(button('Inspect', 'visibility', `data-aof-indicator="${esc(r.id)}"`), iocItems(r))}</tr>`))),
        artifacts: d => list(d, `${number(d.total)} host and network traces. An artifact can also occur in legitimate use of the same software.`, () => table([['Artifact', 'value', '', 'asc'], ['Type', 'type', '', 'asc'], ['Frameworks'], ['Origin'], ['References', 'references', 'hd-num'], ['Actions']], d.rows.map(a => `<tr>
            <td><span class="aof-value hd-mono" title="${esc(a.value)}">${esc(a.value)}</span></td><td>${esc(typeName(a.type))}</td><td>${a.frameworks.length ? names(a.frameworks) : `<span class="hd-muted">${esc(a.labels.slice(0, 2).join(', ')) || 'Not stated'}</span>`}</td><td>${esc(a.origins.map(o => ORIGIN[o] || words(o)).join(', '))}</td><td class="hd-num">${a.references === null ? muted('Unknown') : number(a.references)}</td>
            ${actions(button('Inspect', 'visibility', `data-aof-artifact="${a.id}"`), item('Copy value', 'content_copy', `data-aof-copy="${esc(a.value)}"`))}</tr>`))),
        detections: d => list(d, `${number(d.total)} published rules. MANTIS shows them for reference and does not run or deploy them. ${number(d.unassigned)} do not name a framework.`, () => table([['Rule', 'title', '', 'asc'], ['Framework', 'family', '', 'asc'], ['Format', 'format', '', 'asc'], ['Platform', 'platform', '', 'asc'], ['State', 'state', '', 'asc'], ['Repository'], ['Actions']], d.rows.map(r => `<tr>
            <td><button type="button" class="ti-linkbtn" title="${esc(r.title)}" data-aof-rule="${esc(r.id)}">${esc(r.title)}</button></td><td>${r.framework ? names([{ key: r.framework, name: r.family }]) : r.family ? esc(r.family) : muted('Not stated')}</td><td>${esc(r.format)}</td><td>${esc(r.platform)}</td><td>${r.state === 'Retired' ? badge('medium', 'Retired', 'The author no longer maintains this rule') : esc(r.state)}</td><td>${esc(r.repositories.map(x => x.name).join(', '))}</td>
            ${actions(button('Inspect', 'visibility', `data-aof-rule="${esc(r.id)}"`), item('Copy title', 'content_copy', `data-aof-copy="${esc(r.title)}"`))}</tr>`))),
        research: d => list(d, `${number(d.total)} articles from ${plural(d.publishers, 'publisher')}. Titles, dates and descriptions are those of the provider.`, () => `<div class="aof-library">${d.rows.map(a => `<button type="button" class="aof-card" data-aof-article="${esc(a.id)}">${thumb(a)}<strong>${esc(a.title)}</strong><small>${esc([a.publisher, a.date && formatDate(a.date)].filter(Boolean).join(', '))}</small><span class="aof-text">${esc(a.description)}</span>${a.frameworks.length ? `<small>${icon('smart_toy')} ${esc(a.frameworks.map(f => f.name).join(', '))}</small>` : ''}</button>`).join('')}</div>`),
        actors: d => list(d, `${number(d.total)} threat actors with documented use of AI. Attribution is that of the cited reports.`, () => table([['Threat Actor', 'name', '', 'asc'], ['Type', 'type', '', 'asc'], ['Attributed Country'], ['AI Services'], ['First Reported', 'first'], ['Articles', 'reports', 'hd-num'], ['Actions']], d.rows.map(a => `<tr>
            <td><button type="button" class="ti-linkbtn" data-aof-actor="${esc(a.id)}">${esc(a.name)}</button></td><td>${a.type ? esc(words(a.type)) : muted('Not stated')}</td><td>${places(a.countries)}</td><td>${a.services.length ? esc(a.services.slice(0, 3).join(', ')) + (a.services.length > 3 ? ` +${a.services.length - 3}` : '') : muted('Not stated')}</td><td><span class="ri-date">${a.first_reported ? esc(formatDate(a.first_reported)) : muted('Unknown')}</span></td><td class="hd-num">${count(a.reports)}</td>
            ${actions(button('Inspect', 'visibility', `data-aof-actor="${esc(a.id)}"`), item('Show articles', 'article', go('research', { actor: a.id })) + item('Copy name', 'content_copy', `data-aof-copy="${esc(a.name)}"`))}</tr>`))),
        infrastructure,
    };
    const places = rows => rows.length ? rows.map(c => countryHtml(c.name, c.country_code)).join(', ') : muted('Not stated');
    const pivots = f => (f.ips ? item('Show infrastructure', 'lan', go('infrastructure', { framework: f.key })) : '') + (f.incidents ? item('Show incident indicators', 'fingerprint', go('indicators', { framework: f.key })) : '') + (f.artifacts ? item('Show artifacts', 'layers', go('artifacts', { framework: f.key })) : '') + (f.rules ? item('Show detection rules', 'radar', go('detections', { family: f.name })) : '') + (f.reports ? item('Show research', 'article', go('research', { framework: f.key })) : '');

    // ---- Infrastructure: totals only, never a list of systems ----
    function infrastructure(d) {
        const box = $('aof-content');
        if (!d.available) return list({ available: false }, '', '');
        const c = d.coverage, f = view().filters, kpi = (label, value, text) => `<div class="sigma-stat-card"><span class="info"><h4>${label}</h4><p class="number">${value}</p><small>${esc(text)}</small></span></div>`;
        if (!d.total) { box.innerHTML = stateHtml('search', 'No observations match', 'Change or clear the filters.'); return; }
        const checked = $('aof-check-text')?.value || '', result = $('aof-check-result')?.innerHTML || '';
        box.innerHTML = `<div class="sigma-stats-grid ti-kpis ri-kpis" style="--ri-cards:5">${kpi('Observed Addresses', number(d.total), d.total === d.all ? `Published ${formatDate(d.published_at)}` : `${share(d.total, d.all)} of ${number(d.all)}`)}${kpi('Countries', number(d.countries.length), 'By network registration')}${kpi('Networks', number(d.network_total), 'Unique ASNs')}${kpi('Frameworks', number(d.frameworks.length), `${number(c.several_frameworks)} addresses match several`)}${kpi('Sources', number(d.sources.length), `${number(c.several_sources)} addresses have several`)}</div>
            <p class="hd-alert">${icon('info')} <span>These totals show where the software is concentrated. A network provider or country hosts many customers, so an association does not make it malicious.${f.network ? ` Only AS${esc(f.network)} ${esc(d.network_name)} is shown.` : ''}</span></p>
            <div class="ri-two ri-wide-left">${panel('Observed addresses by country', '<div id="aof-map"></div>', `Country in which the network is registered. Select one to filter.`)}${panel('Top countries', d.countries.length ? rankList(d.countries.slice(0, 10), { name: country, attrs: x => `data-aof-country="${esc(x.country_code)}"`, denominator: c.country }) : none('Unknown'), `Share of ${number(c.country)} addresses with a known country`)}</div>
            <div class="ri-two">${panel('Frameworks', d.frameworks.length ? rankList(d.frameworks.slice(0, 10), { name: plain, attrs: x => `data-aof-framework="${esc(x.key)}"`, denominator: d.total }) : none('No framework is stated.'), 'Select one to open its profile')}${panel('Open ports', d.ports.length ? rankList(d.ports, { name: x => `<span class="hd-mono">${esc(x.name)}</span>`, denominator: d.with_ports }) : none('The sources state no port for this selection.'), `Published for ${number(d.with_ports)} of ${number(d.total)} addresses. MANTIS does not scan.`)}</div>
            <section id="aof-networks"><div class="ti-list-head"><h4>Networks</h4></div>${d.rows.length ? table([['ASN'], ['Network', 'name', '', 'asc'], ['Observed Addresses', 'count', 'hd-num'], ['Share', '', 'hd-num'], ['Actions']], d.rows.map(n => `<tr><td class="hd-mono">AS${esc(n.asn)}</td><td>${n.name ? esc(n.name) : muted('Unknown')}</td><td class="hd-num">${number(n.count)}</td><td class="hd-num">${share(n.count, c.network)}</td>${actions(button('Show only this', 'filter_list', `data-aof-network="${esc(n.asn)}"`), item('Copy ASN', 'content_copy', `data-aof-copy="AS${esc(n.asn)}"`))}</tr>`)) : stateHtml('search', 'No networks match', 'Change the search.')}</section>`;
        $('aof-below').innerHTML = `<div class="ri-two">${panel('Check your own addresses', `<form id="aof-check" class="aof-check"><textarea id="aof-check-text" class="hd-input hd-mono" rows="4" maxlength="60000" aria-label="Addresses or ranges" placeholder="One IP address or range per line">${esc(checked)}</textarea><button type="submit" class="sigma-btn-primary">${icon('search')} Check</button></form><div id="aof-check-result">${result}</div>`, 'Compares addresses from your own network or logs with the saved data. Nothing is sent outside MANTIS and no system is contacted.')}
                ${panel('Data updates', d.snapshots.length ? `<ul class="kb-list">${d.snapshots.slice(0, 8).map(s => `<li><span>${esc(formatDate(s.feed_published_at || s.synchronized_at))}</span><span class="hd-muted">${number(s.record_count)} records, ${number(s.added_count)} added, ${number(s.removed_count)} removed</span></li>`).join('')}</ul>` : none('No update is saved yet.'), 'Saved versions of the feed. A difference is a change in the data, not a number of attacks.')}</div>
            ${panel('Sources', d.source_notes.map(s => `<div class="ti-row"><span class="ti-row-main aof-source"><strong>${s.url ? link(s.url, s.name) : esc(s.name)}</strong>${s.lineage || s.context ? `<small>${esc([s.lineage, s.context].filter(Boolean).join('. '))}</small>` : ''}</span><span class="ti-row-side">${number(s.count)}</span></div>`).join(''), `Addresses reported by each source, without filters. ${d.credit}`, 'aof-wide')}`;
        window.MantisCharts.worldMap($('aof-map'), { rows: d.countries, noun: 'addresses', total: c.country, emptyNote: 'No address observed', onSelect: inspectCountry });
    }
    async function checkAddresses() {
        const box = $('aof-check-result'), values = $('aof-check-text').value.split(/[\s,;]+/).filter(Boolean);
        if (!values.length) { box.innerHTML = none('Enter at least one address.'); return; }
        if (values.length > 1000) { box.innerHTML = none('Check up to 1,000 addresses at a time.'); return; }
        box.innerHTML = stateHtml('loading', 'Checking');
        try {
            const d = await getJson('/api/aof-intelligence/check', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values }) });
            box.innerHTML = `<p class="hd-muted ri-note">${!d.available ? 'No data is saved to compare with.' : `${plural(d.checked, 'entry', 'entries')} checked. ${d.total ? `${plural(d.total, 'address', 'addresses')} found${d.total > d.matches.length ? `, the first ${d.matches.length} are shown` : ''}. A match is a reason to look closer, not proof of compromise.` : 'None is in the saved data. That does not prove an address is safe.'}`}${d.invalid_total ? ` Not checked: ${esc(d.invalid.join(', '))}.` : ''}</p>
                ${d.matches.map(m => `<div class="ti-row"><span class="ti-row-main"><strong class="hd-mono">${esc(m.address)}</strong><small>${esc([m.frameworks.join(', '), m.sources.length && `Sources: ${m.sources.join(', ')}`].filter(Boolean).join('. '))}</small></span><span class="ti-row-side">${m.incidents.length ? button('Incident', 'fingerprint', `data-aof-indicator="${esc(m.incidents[0])}"`) : ''}</span></div>`).join('')}`;
        } catch (error) { box.innerHTML = stateHtml('error', 'The addresses could not be checked', error.message); }
    }

    // ---- Dialogs ----
    const rowLink = (attrs, title, text, side = '') => `<button type="button" class="ti-row" ${attrs}><span class="ti-row-main"><strong>${esc(title)}</strong><small>${esc(text)}</small></span>${side ? `<span class="ti-row-side hd-muted">${side}</span>` : ''}</button>`;
    const articleRows = rows => rows.map(a => rowLink(`data-aof-article="${esc(a.id)}"`, a.title, [a.publisher, a.date && formatDate(a.date)].filter(Boolean).join(', '))).join('');
    const domain = url => { try { return new URL(url).hostname.replace(/^www\./, ''); } catch { return url; } };

    async function inspectFramework(key) {
        const opened = await loadDialog('Framework', `frameworks/${encodeURIComponent(key)}`, d => {
            const f = d.framework, i = d.infrastructure, short = (title, value, text, tab, filters) => `<button type="button" class="sigma-stat-card" ${value ? go(tab, filters) : 'disabled'}><span class="info"><h4 class="aof-kpi">${icon(TABS[tab][1])} ${title}</h4><p class="number">${number(value)}</p><small>${esc(value === null ? 'Not synchronized' : text)}</small></span></button>`;
            return { heading: f.name, footer: `${f.url ? `<a class="sigma-btn-secondary hd-small" href="${esc(safeUrl(f.url))}" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} Open reference</a>` : ''}${button('Copy name', 'content_copy', `data-aof-copy="${esc(f.name)}"`)}`, body: `
                ${f.description ? `<p class="ri-text">${esc(f.description)}</p>` : none(f.documented ? 'The provider has no description.' : 'This framework is known only from infrastructure data. The provider has no profile for it.')}
                <div class="sigma-stats-grid ti-kpis ri-kpis" style="--ri-cards:5">${short('Observed IPs', f.ips, plural(f.countries || 0, 'country', 'countries'), 'infrastructure', { framework: key })}${short('Incident IOCs', f.incidents, 'In linked reports', 'indicators', { framework: key })}${short('Artifacts', f.artifacts, 'Host and network', 'artifacts', { framework: key })}${short('Rules', f.rules, 'Published', 'detections', { family: f.name })}${short('Research', f.reports, 'Articles', 'research', { framework: key })}</div>
                <div class="ri-two"><div>${section('Profile', facts([['Category', f.category ? esc(f.category) : muted('Not documented')], ['Access', f.access ? esc(f.access) : muted('Not stated')], ['Documented use', f.usage ? esc(f.usage) : muted('Not stated')], ['First documented', f.first_documented ? esc(formatDate(f.first_documented)) : muted('Unknown')], ['Other names', esc(f.aliases.join(', '))]]))}</div>
                    <div>${section('References', f.references.length || f.url ? `<ul class="kb-list">${[...new Set([f.url, ...f.references])].filter(Boolean).map(u => `<li>${link(u, domain(u))}</li>`).join('')}</ul>` : none('No reference is published.'))}</div></div>
                ${d.history.length ? section('Observations over time', `<div class="dc-chart" id="aof-history"></div>`, `Hosts reported each day by ${d.history[0].source}.`) : ''}
                ${i ? `<div class="ri-two">${section('Countries', i.countries.length ? rankList(i.countries, { name: country, denominator: i.coverage.country }) : none('Unknown'), 'By network registration')}${section('Networks', i.networks.length ? rankList(i.networks, { name: x => `<span title="${esc(x.name)}">AS${esc(x.asn)} ${esc(x.name)}</span>`, denominator: i.coverage.network }) : none('Unknown'))}</div>${i.shared.length ? section('Observed at the same addresses', rankList(i.shared, { name: plain, attrs: x => `data-aof-framework="${esc(x.key)}"`, denominator: i.total }), 'Other frameworks that match the same addresses. This does not prove they are related.') : ''}` : ''}
                ${d.artifact_types.length || d.rule_formats.length ? `<div class="ri-two">${section('Artifact types', d.artifact_types.length ? rankList(d.artifact_types.slice(0, 6), { name: x => `<span>${esc(typeName(x.name))}</span>`, attrs: x => go('artifacts', { framework: key, type: x.name }), denominator: f.artifacts }) : none('No artifact is published.'))}${section('Rule formats', d.rule_formats.length ? rankList(d.rule_formats.slice(0, 6), { name: plain, attrs: x => go('detections', { family: f.name, format: x.name }), denominator: f.rules }) : none('No rule is published.'))}</div>` : ''}
                ${section(`Research (${number(d.report_total)})`, d.research.length ? articleRows(d.research) : none('No article is linked to this framework.'))}` };
        });
        const chart = opened?.modal.querySelector('#aof-history');
        if (!chart) return;
        const { points } = opened.data.history[0], days = window.MantisCharts.dayRange(points[0].day, points[points.length - 1].day), values = new Map(points.map(p => [p.day, p.value]));
        window.MantisCharts.line(chart, { labels: days, datasets: [{ label: 'Hosts', data: days.map(x => values.has(x) ? values.get(x) : null) }] });
    }

    const KIND = { ip: 'ip', ipv4: 'ip', ipv6: 'ip', domain: 'domain', url: 'url', md5: 'hash', sha1: 'hash', sha256: 'hash' };
    const iocItems = r => item('Copy', 'content_copy', `data-aof-copy="${esc(r.indicator)}"`) + item('Copy defanged', 'content_copy', `data-aof-copy="${esc(defangIoc(r.indicator))}"`) + (KIND[r.type] ? item('Open in IOC Search', 'search', `data-aof-search="${esc(r.indicator)}" data-aof-kind="${KIND[r.type]}"`) + item('Add to case', 'add', `data-aof-case="${esc(r.id)}"`) : '');
    function searchIoc(value, kind) {
        document.querySelector('.mantis-modal')?.mantisClose(true);
        window.mantisRunApprovedAction?.({ tab: kind, value });
    }
    const inspectIndicator = id => loadDialog('Indicator', `indicators/${encodeURIComponent(id)}`, d => {
        const r = d.indicator, o = d.observation;
        return { heading: r.indicator, footer: `${KIND[r.type] ? button('Add to Case', 'add', `data-aof-case="${esc(r.id)}"`) + button('Open in IOC Search', 'search', `data-aof-search="${esc(r.indicator)}" data-aof-kind="${KIND[r.type]}"`) : ''}${button('Copy defanged', 'content_copy', `data-aof-copy="${esc(defangIoc(r.indicator))}"`)}`, body: `
            ${section('Indicator', facts([['Type', esc(typeName(r.type))], ['Campaign', r.campaign ? esc(r.campaign) : muted('Not stated')], ['Notes', esc(r.notes)], ['First seen', r.first_seen ? esc(formatDate(r.first_seen)) : muted('Not stated')], ['Added by provider', r.date_added ? esc(formatDate(r.date_added)) : ''], ['Network', r.asn ? `AS${esc(r.asn)} ${esc(r.network)}` : ''], ['Network checked', r.network_checked ? esc(formatDate(r.network_checked)) : ''], ['Reference', r.reference ? link(r.reference, domain(r.reference)) : muted('Not published')]]))}
            ${section('Linked reports', d.articles.length ? articleRows(d.articles) : none('No report is linked.'), r.frameworks.length ? `Frameworks in the report: ${r.frameworks.map(f => f.name).join(', ')}` : '')}
            ${section('Infrastructure observations', o ? facts([['Frameworks', names(o.frameworks)], ['Sources', esc(o.sources.join(', '))]]) : none('This indicator is not in the infrastructure data.'), o ? 'The same address was also matched by framework scans. That is a separate observation.' : '')}` };
    });
    function inspectArtifact(a) {
        if (!a) return;
        dialog({ title: typeName(a.type), body: `<pre class="ri-note-text wrap" tabindex="0">${esc(a.value)}</pre>${section('Details', facts([['Frameworks', a.frameworks.length ? names(a.frameworks) : ''], ['Labels in source', esc(a.labels.join(', '))], ['Origin', esc(a.origins.map(o => ORIGIN[o] || words(o)).join(', '))], ['References', a.references === null ? muted('Unknown') : number(a.references)]]), 'The provider publishes the number of references for an artifact, not the references themselves.')}`,
            footer: `${a.rule_family ? button(`${a.rule_family} detection rules`, 'radar', go('detections', { family: a.rule_family })) : ''}${button('Copy value', 'content_copy', `data-aof-copy="${esc(a.value)}"`)}` });
    }
    const inspectRule = async id => {
        const opened = await loadDialog('Detection rule', `detections/${encodeURIComponent(id)}`, d => {
            const r = d.rule, target = r.format === 'Sigma' ? '' : r.format === 'YARA' ? ['yara-explorer', 'YARA'] : ['hunting-library', 'Hunting Library'];
            return { heading: r.title, footer: `${r.text ? `${r.format === 'Sigma' ? `<button type="button" class="sigma-btn-secondary hd-small" data-rule-convert>${icon('sync')} Open in SIGMA converter</button>` : ''}<button type="button" class="sigma-btn-secondary hd-small" data-rule-download>${icon('download')} Download</button><button type="button" class="sigma-btn-secondary hd-small" data-rule-copy>${icon('content_copy')} Copy rule</button>` : ''}${target ? button(`Open ${target[1]}`, 'open_in_new', `data-aof-open="${target[0]}"`) : ''}`, body: `
                ${r.state === 'Retired' ? `<p class="hd-alert">${icon('info')} <span>The author has retired this rule.</span></p>` : ''}${r.description ? `<p class="ri-text">${esc(r.description)}</p>` : ''}
                ${section('Details', facts([['Framework', r.framework ? names([{ key: r.framework, name: r.family }]) : r.family ? esc(r.family) : muted('Not stated')], ['Format', esc(r.format)], ['Platform', esc(r.platform)], ['Category', esc(r.category)], ['State', esc(r.state)], ['Telemetry', esc(r.telemetry)], ['Rule ID', r.original_id ? `<span class="hd-mono">${esc(r.original_id)}</span>` : '']]))}
                ${section('Rule', r.text ? `<pre class="ri-note-text wrap" tabindex="0">${esc(r.text)}</pre>` : stateHtml('error', 'The rule text could not be loaded', d.error || 'The provider did not publish it.'), r.text ? 'Test the rule before you use it. MANTIS does not run or deploy it.' : '')}
                ${section('Origin and license', r.origins.map(o => `<div class="ti-row"><span class="ti-row-main"><strong>${o.url ? link(o.url, o.name) : esc(o.name)}</strong><small>${esc(o.author)}</small></span><span class="ti-row-side">${o.license_url ? link(o.license_url, o.license || 'License') : esc(o.license || 'License not stated')}</span></div>`).join('') || none('Not stated'))}` };
        });
        const r = opened?.data.rule;
        opened?.modal.addEventListener('click', async event => {
            if (event.target.closest('[data-rule-copy]')) window.showNotification?.(await copyText(r.text) ? 'Copied' : 'The text could not be copied', 'info');
            if (event.target.closest('[data-rule-download]')) save(new Blob([r.text], { type: 'text/plain' }), r.filename);
            if (event.target.closest('[data-rule-convert]')) { opened.modal.mantisClose(true); window.openSigmaConverter?.(r.text); }
        });
    };
    const inspectArticle = id => loadDialog('Article', `research/${encodeURIComponent(id)}`, d => {
        const a = d.article;
        return { heading: a.title, footer: `${button('Add to Case', 'add', `data-aof-case="${esc(a.id)}" data-aof-case-kind="article"`)}${d.cti_article ? button('Open in CTI Articles', 'article', `data-aof-cti="${esc(d.cti_article)}"`) : ''}${d.indicators ? button(`Show ${plural(d.indicators, 'indicator')}`, 'fingerprint', go('indicators', { article: a.id })) : ''}${a.url ? `<a class="sigma-btn-primary hd-small" href="${esc(safeUrl(a.url))}" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} Read original</a>` : ''}`, body: `
            <p class="ca-meta"><span>${esc(a.publisher)}</span><span>${a.date ? esc(formatDate(a.date)) : 'Date unknown'}</span></p><p class="ri-text">${esc(a.description)}</p>${a.private ? none('This report is not public, so there is no link.') : ''}
            ${section('Classification', facts([['AI involvement', esc(words(a.category))], ['Evidence type', esc(EVIDENCE[a.evidence_type] || words(a.evidence_type))], ['Frameworks', a.frameworks.length ? names(a.frameworks) : muted('Not stated')], ['AI tools', esc(a.ai_tools.join(', '))], ['Threat actors', d.actors.length ? `<span class="aof-names">${d.actors.map(x => `<button type="button" class="ti-linkbtn" data-aof-actor="${esc(x.id)}">${esc(x.name)}</button>`).join('')}</span>` : esc(a.actor_names.join(', '))], ['Affected countries', a.countries.length ? places(a.countries) : ''], ['Sectors', esc([...a.sectors, ...a.industries].join(', '))], ['Topics', esc(a.topics.join(', '))]]))}
            ${d.behaviours.length ? section('Documented behaviour', d.behaviours.map(b => `<details class="hd-fold"><summary>${icon('chevron_right', 'hd-fold-caret')}<strong>${esc(b.title || words(b.category))}</strong></summary><p class="ri-text">${esc(b.observation)}</p>${b.telemetry ? `<p class="hd-muted ri-note">Where to look: ${esc(b.telemetry)}</p>` : ''}</details>`).join('')) : ''}
            ${d.statistics.length ? section('Figures in the report', `<ul class="kb-list">${d.statistics.map(s => `<li><span>${esc(s.label)}</span><strong>${typeof s.value === 'number' ? number(s.value) : esc(s.value)}</strong>${s.context ? `<span class="hd-muted">${esc(s.context)}</span>` : ''}</li>`).join('')}</ul>`) : ''}` };
    });
    const inspectActor = id => loadDialog('Threat actor', `actors/${encodeURIComponent(id)}`, ({ actor: a, research }) => ({
        heading: a.name, footer: `${research.length ? button('Show articles', 'article', go('research', { actor: a.id })) : ''}${button('Copy name', 'content_copy', `data-aof-copy="${esc(a.name)}"`)}`, body: `<p class="ri-text">${esc(a.usage)}</p>
            ${section('Profile', facts([['Other names', esc(a.aliases.join(', '))], ['Type', a.type ? esc(words(a.type)) : muted('Not stated')], ['Motivation', a.motivation ? esc(words(a.motivation)) : muted('Not stated')], ['Attributed country', places(a.countries)], ['AI services', esc(a.services.join(', '))], ['Uses AI for', esc(a.ai_use.map(words).join(', '))], ['Campaigns', esc(a.campaigns.join(', '))], ['Evidence type', esc(EVIDENCE[a.evidence_type] || words(a.evidence_type))], ['First reported', a.first_reported ? esc(formatDate(a.first_reported)) : muted('Unknown')]]), 'Attribution is that of the cited reports.')}
            ${section('References', a.references.length ? `<ul class="kb-list">${a.references.map(u => `<li>${link(u, domain(u))}</li>`).join('')}</ul>` : none('No reference is published.'))}${section(`Articles (${number(research.length)})`, research.length ? articleRows(research.slice(0, 10)) : none('No article is linked.'))}`,
    }));

    // ---- Explicit analyst actions ----
    function save(blob, name) {
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = name;
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    }
    async function exportCsv() {
        const page = pageId(), v = view();
        try {
            const response = await fetch(`/api/aof-intelligence/export/${page}?${new URLSearchParams({ ...v.filters, sort: v.sort })}`);
            if (!response.ok) throw new Error('The server did not return the file.');
            save(await response.blob(), `aof-${page}.csv`);
        } catch (error) { window.showNotification?.(`Export failed. ${error.message}`, 'error'); }
    }
    const evidence = a => ({ kind: 'article', title: a.title, source: a.publisher ? `${a.publisher} (AOF Intelligence)` : 'AOF Intelligence', record_id: a.id, url: a.url, published_at: a.date, snapshot: Object.fromEntries(Object.entries({ description: a.description, frameworks: (a.frameworks || []).map(f => f.name), threat_actors: a.actor_names }).filter(([, v]) => v?.length)) });
    async function addToCase(id, kind) {
        const T = window.CaseTools;
        try {
            if (kind === 'article') { const { article } = await getJson(`/api/aof-intelligence/research/${encodeURIComponent(id)}`); return T.addToCase({ items: [T.evidenceItem(evidence(article))], open: 'evidence' }); }
            const { indicator: r } = await getJson(`/api/aof-intelligence/indicators/${encodeURIComponent(id)}`);
            T.addToCase({ open: 'indicators', notice: 'The indicator is saved with its report as reference. A new indicator starts with the assessment Unknown.', items: [T.iocItem(r.indicator, [typeName(r.type), r.article_title].filter(Boolean).join(', '), { description: [r.article_title && `Published in: ${r.article_title}`, r.campaign && `Campaign: ${r.campaign}`].filter(Boolean).join('\n'), references: [r.reference].filter(Boolean) })] });
        } catch (error) { window.showNotification?.(`The record could not be loaded. ${error.message}`, 'error'); }
    }

    window.openAofIntelligence = () => { build(); $('aof-intel-pane').style.display = 'block'; load(); };
})();

// Today's Intelligence: what the connected sources reported in the chosen period.
(function () {
    const { escapeHtml: esc, icon, badge, formatDate, safeUrl, plainText, copyText, openModal, stateHtml, getJson, countries } = window.MantisUtils;
    const $ = id => document.getElementById(id);
    const number = value => Number(value || 0).toLocaleString();
    const plural = (n, one, many = `${one}s`) => `${number(n)} ${Number(n) === 1 ? one : many}`;
    const TABS = { overview: ['Overview', 'grid_view'], threats: ['Threat Activity', 'monitoring'], research: ['Research', 'article'], sources: ['Sources', 'database'] };
    const RANGES = { today: 'Today', '24h': 'Past 24 hours', '48h': 'Past 48 hours', '7d': 'Past 7 days', '30d': 'Past 30 days' };
    const STATUS = { ok: ['Working', 'valid'], empty: ['No records', 'neutral'], partial: ['Partly available', 'medium'], stale: ['Outdated', 'medium'], error: ['Failed', 'critical'],
        not_configured: ['Not set up', 'neutral'], not_synced: ['Not synchronized', 'neutral'], skipped: ['Not used', 'neutral'] };
    const LEVEL = { high: ['critical', 'High'], medium: ['medium', 'Medium'], low: ['neutral', 'Low'] };
    const FILTERS = ['keyword', 'source', 'severity', 'group', 'country', 'sector'];
    const PAGE = 10, POLL_MS = 2000;
    const state = { tab: 'overview', section: { threats: 'vulnerabilities', research: 'articles' }, page: 1, priorityPage: 1, data: null, briefing: null, request: 0, timer: 0, poll: 0, brief: null, report: null };

    // ---- Data access ----
    const isTeamServer = () => Boolean(window.MantisAuth?.isServerMode?.());
    const canAdminRefresh = () => !isTeamServer() || Boolean(window.MantisAuth?.isAdmin?.());
    const localKey = (input, stored) => $(input)?.value?.trim() || localStorage.getItem(stored) || '';
    const providerKeys = () => isTeamServer() ? {} : ({ rwlive_key: localKey('rwlive-key', 'ioc_rwlive_key'), abusech_key: localKey('abusech-key', 'ioc_abusech_key'), github_key: localKey('github-key', 'ioc_github_key'),
        vt_key: localKey('vt-key', 'ioc_vt_key'), greynoise_key: localKey('greynoise-key', 'ioc_greynoise_key'), otx_key: localKey('otx-key', 'ioc_otx_key') });
    const value = id => $(`todays-filter-${id}`).value.trim();
    const filters = () => ({ range: value('range'), keyword: value('keyword'), source_type: value('source'), severity: value('severity'), group: value('group'), country: value('country'), sector: value('sector') });
    const lane = name => state.data?.source_lanes?.[name] || {};
    const rowsOf = block => block?.items || [];
    const source = id => (state.data?.sources || []).find(s => s.id === id) || {};
    const when = v => { if (!v) return '–'; const text = String(v).replace(' ', 'T'); return formatDate(/T\d/.test(text) && !/(Z|[+-]\d{2}:?\d{2})$/.test(text) ? `${text}Z` : text); };
    const day = v => when(v).replace(/, \d{1,2}:\d{2}.*$/, '');
    const period = () => RANGES[state.data?.period?.range || value('range')];
    const link = (url, text) => safeUrl(url) ? `<a class="tgm-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(text)} ${icon('open_in_new')}</a>` : esc(text);
    const muted = text => `<span class="hd-muted">${esc(text)}</span>`;
    const titleCell = (title, detail) => `<strong class="ti-title">${title}</strong>${detail ? `<p class="vi-summary" data-ai-source="cti_articles">${esc(detail)}</p>` : ''}`;
    const severity = level => level ? badge(String(level).toLowerCase(), `${String(level)[0].toUpperCase()}${String(level).slice(1).toLowerCase()}`) : muted('Not scored');
    const verification = v => /confirm/i.test(v) ? badge('valid', 'Confirmed') : muted(v ? v[0].toUpperCase() + v.slice(1) : 'Not verified');

    function build() {
        const pane = $('todays-intel-pane');
        if (pane.dataset.ready) return;
        pane.dataset.ready = '1';
        const options = pairs => pairs.map(([v, t]) => `<option value="${v}">${t}</option>`).join('');
        pane.innerHTML = `<header class="page-header"><div class="page-header-main"><div class="page-header-title-row">${icon('wb_sunny', 'page-header-icon')}<h1 class="page-header-title">Today's Intelligence</h1></div>
                <p class="page-header-description">What your intelligence sources reported in the selected period.</p>
                <p id="ti-briefing" class="ti-briefing" aria-live="polite" hidden></p></div>
                <div class="page-header-actions"><select id="todays-filter-range" class="sigma-filter-select" aria-label="Period">${options(Object.entries(RANGES))}</select>
                    <button type="button" id="todays-refresh" class="sigma-btn-secondary">${icon('refresh')} Refresh</button>
                    <button type="button" id="todays-ai-report" class="sigma-btn-secondary">${icon('draw')} Create Report</button></div></header>
            <div class="sigma-header-nav ti-nav"><div class="mantis-tabs sigma-nav-tabs">${Object.entries(TABS).map(([id, [label, symbol]]) => `<button type="button" class="sigma-nav-tab" data-ti-tab="${id}">${icon(symbol)} <span>${label}</span></button>`).join('')}</div>
                <button type="button" id="ti-health" class="ti-health" data-ti-tab="sources" hidden></button></div>
            <div class="sigma-content-area">
                <div class="tgm-toolbar" id="ti-toolbar">
                    <div class="sigma-search-wrap">${icon('search')}<input type="text" id="todays-filter-keyword" class="sigma-search-input" placeholder="Search CVE, actor, malware, indicator or victim" aria-label="Search this period"></div>
                    <details class="mantis-multi" id="ti-filters"><summary class="sigma-filter-select"><span>Filters</span>${icon('keyboard_arrow_down')}</summary><div class="mantis-multi-panel ti-filter-panel">
                        <label>Article source<select id="todays-filter-source" class="sigma-filter-select">${options([['', 'Any type'], ['Analyst', 'Analyst'], ['Media', 'Media'], ['Vendor', 'Vendor'], ['Government', 'Government or CERT'], ['Community', 'Community']])}</select></label>
                        <label>Vulnerability severity<select id="todays-filter-severity" class="sigma-filter-select">${options([['', 'Any severity'], ['CRITICAL', 'Critical'], ['HIGH', 'High'], ['MEDIUM', 'Medium'], ['LOW', 'Low']])}</select></label>
                        <label>Ransomware group<input type="text" id="todays-filter-group" class="hd-input"></label>
                        <label>Country or region<input type="text" id="todays-filter-country" class="hd-input"></label>
                        <label>Victim sector<input type="text" id="todays-filter-sector" class="hd-input"></label>
                        <div class="hd-action-row"><button type="button" class="sigma-btn-secondary hd-small" id="todays-filter-clear">Reset</button></div></div></details>
                </div>
                <div id="ti-notice" class="hd-alert warn" role="status" hidden></div>
                <p id="ti-active" class="hd-muted" hidden></p>
                <div id="todays-intel-content"></div>
                <div id="ti-pager" class="sigma-pagination-bar tgm-pager" style="display: none;"><span class="sigma-pagination-info"></span><div class="sigma-pagination-controls"></div></div>
            </div>`;
        pane.addEventListener('click', onClick);
        ['range', 'source', 'severity'].forEach(id => $(`todays-filter-${id}`).addEventListener('change', () => load()));
        $('todays-refresh').addEventListener('click', () => load(true));
        $('todays-filter-clear').addEventListener('click', () => { FILTERS.forEach(id => { $(`todays-filter-${id}`).value = ''; }); load(); });
        ['keyword', 'group', 'country', 'sector'].forEach(id => {
            $(`todays-filter-${id}`).addEventListener('keydown', event => { if (event.key === 'Enter') load(); });
            $(`todays-filter-${id}`).addEventListener('input', () => { clearTimeout(state.timer); state.timer = setTimeout(load, 900); });
        });
        $('todays-ai-report').addEventListener('click', report);
        pane.addEventListener('change', event => { if (event.target.id === 'ti-priority-type') { state.priorityPage = 1; renderPriorities(); } });
    }

    function onClick(event) {
        const at = name => event.target.closest(`[data-ti-${name}]`)?.dataset[`ti${name[0].toUpperCase()}${name.slice(1)}`];
        if (event.target.closest('a')) return;
        if (event.target.closest('#todays-ai-brief')) return brief();
        const cite = at('cite'), section = at('section'), tab = at('tab'), open = at('open'), article = at('article'), priority = at('priority'), cve = at('cve'), ioc = at('ioc');
        if (cite) { const ref = $('ti-brief-body').querySelector(`[data-ref="${cite}"]`); ref?.scrollIntoView({ block: 'center' }); return ref?.querySelector('a, button')?.focus(); }
        if (section) return show(TABS[tab] ? tab : state.tab, section);
        if (tab) return show(tab);
        if (open) return goto(open, event.target.closest('[data-ti-open]').dataset.tiQuery);
        if (article) return window.ctiOpenArticle(Number(article));
        if (cve) return goto('poc-index', cve);
        if (ioc) return pivotIoc(ioc);
        if (priority) return inspect(shownPriorities()[Number(priority)]);
        if (event.target.closest('#ti-netapi-sync')) return syncNetapi(event.target.closest('button'));
        if (event.target.closest('#ti-api-keys')) return window.openSettingsSection?.('api');
    }
    /** Prefills IOC Search locally without auto-executing external provider requests (TDI-05). */
    function pivotIoc(val) {
        if (!val) return;
        document.querySelector('.mantis-modal')?.mantisClose?.(true);
        document.querySelector('.nav-item[data-tab="ioc-search"]')?.click();
        const inp = $('ioc-input');
        if (inp) { inp.value = val; inp.dispatchEvent(new Event('input', { bubbles: true })); inp.focus(); }
    }
    /** Opens another module, with a search where that module supports one. */
    function goto(tab, query = '') {
        document.querySelector('.mantis-modal')?.mantisClose?.(true);
        if (tab === 'poc-index' && query) { document.querySelector('.nav-item[data-tab="poc-index"]')?.click(); return window.openPocIndexPane(query); }
        if (tab === 'malware' && query) return window.KnowledgeBase?.pivot('malware-tools', query);
        if (tab === 'threat-actors' && query) return window.KnowledgeBase?.pivot('threat-actors', query);
        if (tab === 'osv-malicious') return window.openOsvMaliciousPane ? window.openOsvMaliciousPane() : document.querySelector('.nav-item[data-tab="osv-malicious"]')?.click();
        if (tab === 'ransom-overview') return window.openRansomware ? window.openRansomware(query) : document.querySelector('.nav-item[data-tab="ransom-overview"]')?.click();
        document.querySelector(`.nav-item[data-tab="${tab}"]`)?.click();
        if (tab === 'cti' && query) setTimeout(() => { const box = $('ca-search'); if (box) { box.value = query; box.dispatchEvent(new Event('input')); } }, 400);
    }

    // ---- Loading ----
    async function load(force = false, { localRefresh = false } = {}) {
        clearTimeout(state.timer);
        if (force && !canAdminRefresh()) {
            window.showNotification('Administrator role is required to refresh the shared briefing.', 'info');
            return;
        }
        const f = filters(), key = JSON.stringify(f);
        const chosen = [['Source type', f.source_type], ['Severity', f.severity && f.severity[0] + f.severity.slice(1).toLowerCase()], ['Group', f.group], ['Country or region', f.country], ['Sector', f.sector]].filter(x => x[1]);
        $('ti-active').hidden = !chosen.length;
        $('ti-active').textContent = chosen.length ? `Filtered by ${chosen.map(([k, v]) => `${k.toLowerCase()}: ${v}`).join(', ')}` : '';
        $('ti-filters').querySelector('summary > span').textContent = chosen.length ? `Filters (${chosen.length})` : 'Filters';
        const request = ++state.request;
        const box = $('todays-intel-content');
        if (!state.data && !state.briefing) box.innerHTML = stateHtml('loading', 'Loading the briefing', '');
        else box.setAttribute('aria-busy', 'true');
        if (force) { $('todays-refresh').disabled = true; $('todays-refresh').innerHTML = `${icon('progress_activity', 'mantis-spin')} Refreshing`; }
        try {
            const data = await getJson('/api/todays-intelligence', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...providerKeys(), ...f, limit: 40, refresh: force === true, local_refresh: localRefresh === true }) });
            if (request !== state.request) return;
            setBriefing(data.briefing);
            if (data.pending) return showPending();
            receive(data, key);
        } catch (error) {
            if (request !== state.request) return;
            if (state.data) window.showNotification(error.message, 'error');
            else box.innerHTML = stateHtml('error', 'Intelligence could not be loaded', error.message);
            if (force) setBriefing(state.briefing);
        } finally {
            if (request === state.request) box.removeAttribute('aria-busy');
        }
    }
    /** Shown only while no briefing was ever stored. */
    function showPending() {
        const b = state.briefing;
        state.data = null;
        $('ti-pager').style.display = 'none';
        $('todays-intel-content').innerHTML = b.collecting ? stateHtml('loading', 'Collecting intelligence', 'The first collection usually takes less than a minute. Later visits show the stored briefing at once.')
            : stateHtml('error', 'No intelligence collected yet', `${b.error || 'The last collection did not finish.'} Press Refresh to try again.`);
    }
    // Dates and times of the briefing are shown as the MANTIS host wrote them, in its time zone.
    const longDate = iso => { const [y, m, d] = iso.slice(0, 10).split('-').map(Number); return new Date(Date.UTC(y, m - 1, d)).toLocaleDateString('en-GB', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }).replace(/^(\w+) /, '$1, '); };
    const shortDate = iso => { const [y, m, d] = iso.slice(0, 10).split('-').map(Number); return new Date(Date.UTC(y, m - 1, d)).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }); };
    const clock = iso => { const [h, m] = iso.slice(11, 16).split(':').map(Number); return `${h % 12 || 12}:${String(m).padStart(2, '0')} ${h < 12 ? 'AM' : 'PM'}`; };
    const names = ids => ids.map(id => source(id).name || ({ ransomware: 'Ransomware sources' }[id] || id.replace(/_/g, ' '))).join(', ');

    function setBriefing(b) {
        const was = state.briefing;
        state.briefing = b;
        clearTimeout(state.poll);
        const refreshBtn = $('todays-refresh');
        if (refreshBtn) {
            const allowed = canAdminRefresh();
            refreshBtn.hidden = !allowed;
            refreshBtn.disabled = !allowed || !!b?.collecting;
            refreshBtn.innerHTML = b?.collecting ? `${icon('progress_activity', 'mantis-spin')} Refreshing` : `${icon('refresh')} Refresh`;
        }
        if (b?.collecting) state.poll = setTimeout(poll, POLL_MS);
        return was;
    }
    async function poll() {
        if (!$('todays-intel-pane').offsetParent) return; // the page asks again when it is opened
        let next;
        try { next = await getJson('/api/todays-intelligence/status'); } catch { state.poll = setTimeout(poll, POLL_MS * 3); return; }
        const was = setBriefing(next);
        if (next.collecting) return;
        if (next.collected_at && next.collected_at !== was?.collected_at) {
            await load();
            window.showNotification(next.result === 'partial' ? 'Briefing updated. Some sources did not answer completely.' : 'Briefing updated', next.result === 'partial' ? 'info' : 'success');
        } else if (state.data) renderBriefing();
        else showPending();
    }
    function renderBriefing() {
        const b = state.briefing, p = state.data?.period, line = $('ti-briefing'), notice = $('ti-notice');
        line.hidden = !b?.date || !p;
        notice.hidden = true;
        if (line.hidden) return;
        const from = p.start, to = p.end, sameDay = from.slice(0, 10) === to.slice(0, 10);
        line.innerHTML = `<strong>Intelligence date: ${esc(longDate(b.date))}</strong><span>Last refreshed: ${esc(clock(b.collected_at))} (${esc(b.timezone)})</span>
            <span>Covers ${esc(sameDay ? `${shortDate(from)}, ${clock(from)} to ${clock(to)}` : `${shortDate(from)}, ${clock(from)} to ${shortDate(to)}, ${clock(to)}`)}</span>`;
        const text = [];
        if (!b.is_current) text.push(`This briefing is from ${longDate(b.date)}, not from today.${b.collecting ? ' Today\'s intelligence is being collected.' : ''}`);
        if (!b.collecting && b.last_result === 'failed') text.push(`The refresh at ${clock(b.last_attempt_at)}${b.last_attempt_at.slice(0, 10) === b.today ? '' : ` on ${shortDate(b.last_attempt_at)}`} failed. ${b.error} The earlier briefing is kept.`);
        else if (!b.collecting && b.last_result === 'interrupted') text.push('The last refresh did not finish. The earlier briefing is kept.');
        else if (b.result === 'partial') text.push(`Incomplete collection: ${names(b.failed_sources)} did not answer completely.`);
        notice.hidden = !text.length;
        notice.className = `hd-alert${b.is_current && b.last_result !== 'failed' ? '' : ' warn'}`;
        notice.innerHTML = `${icon('info')}<span>${esc(text.join(' '))}</span>`;
    }
    function receive(data, key) {
        state.data = data;
        if (state.key !== `${key}${data.generated_at}`) { state.brief = state.report = null; state.page = state.priorityPage = 1; }
        state.key = `${key}${data.generated_at}`;
        const used = data.sources.filter(s => !['not_configured', 'skipped'].includes(s.status)), bad = used.filter(s => ['error', 'partial', 'stale', 'not_synced'].includes(s.status));
        $('ti-health').hidden = false;
        $('ti-health').innerHTML = `${icon(bad.length ? 'error' : 'check_circle', bad.length ? 'ti-warn' : 'ti-ok')} ${bad.length ? `${plural(bad.length, 'source')} need${bad.length === 1 ? 's' : ''} attention` : `All ${used.length} sources answered`}`;
        renderBriefing();
        render();
    }
    function show(tab, section) {
        state.tab = tab;
        if (section) state.section[tab] = section;
        state.page = 1;
        render();
        $('todays-intel-pane').scrollIntoView({ block: 'start' });
    }
    function render() {
        document.querySelectorAll('.sigma-nav-tab[data-ti-tab]').forEach(b => { const on = b.dataset.tiTab === state.tab; b.classList.toggle('active', on); b.setAttribute('aria-pressed', String(on)); });
        $('ti-toolbar').hidden = state.tab === 'sources';
        $('ti-pager').style.display = 'none';
        if (!state.data) return;
        ({ overview: renderOverview, sources: renderSources }[state.tab] || renderSection)();
        window.MantisAIGate?.apply();
    }

    // ---- Overview ----
    /** Explains an empty panel: nothing reported, not set up and not reachable are different answers. */
    function emptyText(ids, nothing) {
        const all = ids.map(source).filter(s => s.status), failed = all.filter(s => ['error', 'not_synced'].includes(s.status)), usable = all.filter(s => ['ok', 'empty', 'partial', 'stale'].includes(s.status));
        if (all.length && all.every(s => s.status === 'skipped')) return 'These sources are not used while a country or region is selected.';
        if (!usable.length && failed.length) return `No answer from ${failed.map(s => s.name).join(', ')}.`;
        if (!usable.length && all.length) return `${all.map(s => s.name).join(', ')}: not set up.`;
        return nothing + (failed.length ? ` No answer from ${failed.map(s => s.name).join(', ')}.` : '');
    }
    const row = ({ title, meta, side = '', attrs = '', url = '', withheld = false }) => {
        if (withheld) attrs += ' data-ai-withheld';
        const inner = `<span class="ti-row-main"><strong>${esc(title)}</strong><small>${meta}</small></span>${side ? `<span class="ti-row-side">${side}</span>` : ''}`;
        return safeUrl(url) ? `<a class="ti-row" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${inner}</a>` : attrs ? `<button type="button" class="ti-row" ${attrs}>${inner}</button>` : `<div class="ti-row">${inner}</div>`;
    };
    /** Lists that the page context of the AI chat leaves out: restricted sources, or sources that an administrator can confirm. */
    const AI_RULE = { ransomware: ['aiWithheld', ''], social: ['aiWithheld', ''], malware: ['aiWithheld', ''], community: ['aiSource', 'AlienVault OTX'], telegram: ['aiSource', 'cti_articles'] };
    function applyAiRule(box, id) {
        delete box.dataset.aiWithheld; delete box.dataset.aiSource;
        if (AI_RULE[id]) box.dataset[AI_RULE[id][0]] = AI_RULE[id][1];
    }
    const panel = (title, total, rows, empty, tab, section, note = '') => `<section class="sigma-panel ti-panel" ${AI_RULE[section] ? section === 'telegram' ? 'data-ai-source="cti_articles"' : 'data-ai-withheld' : ''}><div class="ti-panel-head"><h4>${title}</h4>${total === null ? '' : `<span class="hd-muted">${total}</span>`}
        <button type="button" class="ti-all" data-ti-tab="${tab}" data-ti-section="${section}">View all ${icon('chevron_right')}</button></div>${rows.length ? rows.slice(0, 5).join('') : `<p class="ti-none">${esc(empty)}</p>`}${note ? `<p class="hd-muted ti-note">${esc(note)}</p>` : ''}</section>`;
    const join = (...parts) => parts.filter(Boolean).map(p => p.html ?? esc(p)).join(' · '), inCountry = value => value ? { html: countries(value) } : '';

    function renderOverview() {
        const d = state.data, cves = d.priority_cves || [], actors = d.mentions?.actors || [], malware = d.mentions?.malware || [], attacks = rowsOf(lane('netapi_compromised')), campaigns = lane('tweetfeed').campaigns || [];
        const metric = id => d.metrics.find(m => m.id === id)?.value;
        const total = (id, noun) => metric(id) === null || metric(id) === undefined ? null : `${number(metric(id))} ${metric(id) === 1 ? noun.replace(/s$/, '') : noun}`;
        const emerging = [
            ...[...actors.map(a => ['Threat actor', a]), ...malware.map(m => ['Malware', m])].sort((a, b) => b[1].mentions - a[1].mentions).slice(0, 2).map(([type, a]) => row({ title: a.name, meta: `${type} · ${plural(a.mentions, a.observations ? 'record' : 'article')}`, attrs: 'data-ti-tab="research" data-ti-section="entities"' })),
            ...campaigns.slice(0, 1).map(c => row({ withheld: true, title: c.name, meta: join('Campaign on TweetFeed', plural(c.ioc_count, 'indicator')), attrs: 'data-ti-tab="threats" data-ti-section="social"' })),
            ...attacks.slice(0, 3).map(a => row({ title: a.name, meta: `Honeypot attacks · ${plural(a.unique_ips, 'IP address', 'IP addresses')}`, attrs: 'data-ti-tab="threats" data-ti-section="honeypots"' })),
        ];
        applyAiRule($('todays-intel-content'));
        $('todays-intel-content').innerHTML = `<section class="sigma-panel ti-brief"><div class="hd-action-row"><h4>Daily intelligence brief</h4><button type="button" id="todays-ai-brief" class="sigma-btn-secondary hd-small">${icon('auto_awesome')} <span>Write brief with AI</span></button></div><div id="ti-brief-body"></div></section>
            <section class="ti-priorities"><div class="ti-panel-head"><h4>Priorities</h4><span class="hd-muted">Ranked by the evidence found in this period</span><select id="ti-priority-type" class="sigma-filter-select" aria-label="Type"><option value="">All types</option>${[...new Set((d.priorities || []).map(p => p.type))].map(t => `<option>${esc(t)}</option>`).join('')}</select></div><div id="ti-priority-table"></div>
                <div id="ti-priority-pager" class="sigma-pagination-bar tgm-pager" style="display: none;"><span class="sigma-pagination-info"></span><div class="sigma-pagination-controls"></div></div></section>
            <details class="ti-overview-counts"><summary>Reporting totals</summary><div class="sigma-stats-grid ti-kpis">${d.metrics.map(m => `<button type="button" class="sigma-stat-card" data-ti-tab="${m.tab}" data-ti-section="${{ cves: 'vulnerabilities', kev: 'vulnerabilities', ransomware: 'ransomware', breaches: 'breaches', articles: 'articles', honeypot: 'honeypots' }[m.id]}"><span class="info"><h4>${esc(m.label)}</h4><p class="number">${m.value === null ? '–' : number(m.value)}</p><small>${esc(m.detail)}</small></span></button>`).join('')}</div></details>
            <div class="ti-panels">
                ${panel('Vulnerabilities', total('cves', 'new'), cves.map(c => row({ title: c.cve, meta: esc(plainText(c.title).slice(0, 90)), side: c.kev_date ? badge('high', 'Known Exploited') : severity(c.severity), attrs: `data-ti-cve="${esc(c.cve)}"` })), emptyText(['nvd', 'kev', 'github_advisories'], 'No vulnerabilities reported in this period.'), 'threats', 'vulnerabilities')}
                ${panel('Ransomware claims', total('ransomware', 'victims'), rowsOf(d.ransomware).map(v => row({ title: v.name, meta: join(v.group, inCountry(v.country), v.sector), side: muted(day(v.discovered)), attrs: `data-ti-open="ransom-overview" data-ti-query="${esc(v.name)}"` })), emptyText(['ransomlook', 'ransomware.live'], `No victims claimed in this period.${d.ransomware.latest ? ` Latest claim: ${day(d.ransomware.latest)}.` : ''}`), 'threats', 'ransomware')}
                ${panel('Breach reports', total('breaches', 'reports'), rowsOf(lane('breaches')).filter(b => !b.ransomware_group).map(b => row({ title: b.organization || b.title, meta: join(b.source, inCountry(b.country)), side: verification(b.verification), url: b.url })), emptyText(['breaches'], 'No breach reports in this period.'), 'threats', 'breaches')}
                ${panel('Research', total('articles', 'articles'), rowsOf(d.cti).map(a => row({ title: a.title, meta: join(a.source, day(a.published)), attrs: `data-ti-article="${Number(a.id)}"` })), emptyText(['cti'], `No articles collected in this period.${d.cti.last_collected ? ` Last collection: ${when(d.cti.last_collected)}.` : ''}`), 'research', 'articles')}
                ${panel('Emerging threats', null, emerging, emptyText(['netapi_compromised', 'tweetfeed'], 'No emerging threats in this period.'), 'threats', 'honeypots')}
                ${panel('Telegram', source('telegram_monitor').count === undefined || source('telegram_monitor').status === 'not_configured' ? null : `${number(source('telegram_monitor').count)} messages`, rowsOf(lane('telegram_monitor')).map(m => row({ title: m.channel_title, meta: esc(plainText(m.summary).slice(0, 110)) || 'Media only', side: m.matched_targets?.length ? badge('high', 'Target match') : muted(day(m.published)), attrs: 'data-ti-tab="threats" data-ti-section="telegram"' })), emptyText(['telegram_monitor'], 'No messages in this period.'), 'threats', 'telegram')}
                <section class="sigma-panel ti-panel" id="ti-enterprise" data-ai-withheld hidden></section>
            </div>`;
        renderEnterprise();
        renderBrief();
        renderPriorities();
    }
    /** Records of commercial providers that this account loaded in the last day. MANTIS holds them already, so this sends no request to a provider. */
    async function renderEnterprise() {
        const box = $('ti-enterprise');
        if (!box || !window.EnterpriseIntel?.configured().length) return;
        let items;
        try { ({ items } = await getJson('/api/enterprise/opened')); } catch { return; } // an addition to the page, so an error hides it
        if (!box.isConnected || !items.length) return;
        const KIND = { actor: 'Threat actor', malware: 'Malware', vulnerability: 'Vulnerability', file: 'File', report: 'Report' };
        box.innerHTML = `<div class="ti-panel-head"><h4>Enterprise Intelligence</h4><span class="hd-muted">${number(items.length)} in 24 hours</span></div>${items.slice(0, 5).map(r => row({ title: r.title, meta: join(KIND[r.kind], r.assessment[0] && `${r.assessment[0].label}: ${r.assessment[0].value}`, window.EnterpriseIntel.name(r.provider)), url: r.url })).join('')}`;
        box.hidden = false;
    }
    document.addEventListener('mantis:enterprise-changed', () => { const box = $('ti-enterprise'); if (box) { box.hidden = true; box.replaceChildren(); renderEnterprise(); } });
    const shownPriorities = () => { const type = $('ti-priority-type')?.value; return (state.data.priorities || []).filter(p => !type || p.type === type); };
    function renderPriorities() {
        const items = shownPriorities(), from = (state.priorityPage - 1) * PAGE;
        $('ti-priority-table').innerHTML = items.length ? `<div class="hd-table-wrap"><table class="hd-table ti-priority"><colgroup><col><col><col><col><col><col></colgroup><thead><tr><th>Priority</th><th>Intelligence</th><th>Type</th><th>Evidence</th><th>Latest</th><th></th></tr></thead><tbody>${items.slice(from, from + PAGE).map((p, i) => `<tr${p.type === 'Ransomware' ? ' data-ai-withheld' : ''}>
            <td>${badge(...LEVEL[p.level])}</td><td>${titleCell(p.type === 'Vulnerability' ? `<span class="hd-mono">${esc(p.title)}</span>` : esc(p.title), plainText(p.summary))}</td><td>${esc(p.type)}</td>
            <td><ul class="ti-evidence">${p.evidence.slice(0, 2).map(e => `<li title="${esc(e.text)}">${esc(e.text)}</li>`).join('')}</ul>${p.evidence.length > 2 ? muted(`${p.evidence.length - 2} more`) : ''}</td>
            <td>${esc(day(p.date))}</td><td><button type="button" class="sigma-btn-secondary hd-small" data-ti-priority="${from + i}">Inspect</button></td></tr>`).join('')}</tbody></table></div>`
            : `<p class="ti-none">No record in this period has enough evidence to be ranked.</p>`;
        window.renderPager($('ti-priority-pager'), { page: state.priorityPage, pageSize: PAGE, total: items.length, noun: 'priorities', onGo: page => { state.priorityPage = page; renderPriorities(); } });
        if (items.length <= PAGE) $('ti-priority-pager').style.display = 'none';
    }
    function inspect(p) {
        const target = { 'poc-index': 'Open in Vulnerability Intel', 'ransom-overview': 'Open Ransomware Intelligence', 'breach-watcher': 'Open Breach Monitoring', cti: 'Search CTI Articles', 'tg-channel-mon': 'Open Telegram Monitoring' }[p.tab];
        const caseBtn = window.CaseTools ? `<button type="button" class="sigma-btn-secondary" id="ti-add-case">${icon('add')} Add to Case</button>` : '';
        const modal = openModal({ title: p.title, tag: badge(...LEVEL[p.level], 'Priority'),
            body: `<p>${esc(plainText(p.summary))}</p><dl class="hd-meta-list"><dt>Type</dt><dd>${esc(p.type)}</dd><dt>Suggested step</dt><dd>${esc(p.action)}</dd><dt>Latest record</dt><dd>${esc(when(p.date))}</dd></dl>
                <h4 class="mantis-section">Evidence</h4><ul class="kb-list">${p.evidence.map(e => `<li>${link(e.url, e.text)} <span class="hd-muted">${esc(e.source)}</span></li>`).join('')}</ul>
                <p class="hd-muted">The rank adds up this evidence. It does not know which products or suppliers you use.</p>`,
            footer: `${caseBtn}${target ? `<button type="button" class="sigma-btn-primary" id="ti-goto">${target}</button>` : ''}` });
        modal.querySelector('#ti-goto')?.addEventListener('click', () => goto(p.tab, p.query));
        modal.querySelector('#ti-add-case')?.addEventListener('click', () => {
            const evSources = [...new Set((p.evidence || []).map(e => e.source).filter(Boolean))];
            const items = [window.CaseTools.evidenceItem({
                kind: 'intelligence',
                title: `${p.type}: ${p.title}`,
                source: evSources[0] || "Today's Intelligence",
                record_id: `tdi:${String(p.type || '').toLowerCase()}:${p.query || p.title}:${String(p.date || '').slice(0, 10)}`,
                published_at: p.date || undefined,
                collected_at: state.data?.generated_at || undefined,
                snapshot: {
                    evidence_type: 'todays_intelligence_priority',
                    priority_level: p.level,
                    type: p.type,
                    summary: p.type === 'Ransomware' ? 'Source-reported leak-site claim (unverified).' : plainText(p.summary).slice(0, 1000),
                    supporting_sources: evSources,
                    evidence: (p.evidence || []).slice(0, 10).map(e => ({ text: e.text, source: e.source, url: e.url || '' })),
                    caveat: 'Source-reported briefing record; requires analyst verification.',
                },
            })];
            window.CaseTools.addToCase({ open: 'evidence', items });
        });
    }

    // ---- AI brief and report ----
    const cited = (text, tag) => esc(text).replace(/\[(\d+(?:, \d+)*)\]/g, (_, ids) => ids.split(', ').map(n => tag === 'button' ? `<button type="button" class="ir-cite" data-ti-cite="${n}" title="Go to source ${n}">${n}</button>` : `<span class="ir-cite">${n}</span>`).join(''));
    const bullets = (title, items, tag) => items?.length ? `<h4 class="mantis-section">${title}</h4><ul class="ca-points">${items.map(i => `<li>${cited(i, tag)}${/\[\d/.test(i) ? '' : ' <span class="hd-muted">No source cited</span>'}</li>`).join('')}</ul>` : '';
    const steps = (title, items, tag) => items?.length ? `<h4 class="mantis-section">${title}</h4><ul class="ca-points">${items.map(i => `<li>${cited(i, tag)}</li>`).join('')}</ul>` : '';
    const references = refs => `<h4 class="mantis-section">Sources</h4>${refs?.length ? `<ol class="ir-refs">${refs.map(r => `<li data-ref="${r.n}">${r.article_id ? `<button type="button" class="ti-linkbtn" data-ti-article="${Number(r.article_id)}">${esc(r.title)}</button>` : link(r.url, r.title)} <span class="hd-muted">${esc([r.source, r.date && day(r.date)].filter(Boolean).join(', '))}</span></li>`).join('')}</ol>` : '<p class="hd-muted">The AI provider cited no sources. Treat this text as unsupported.</p>'}`;
    const origin = d => `<p class="hd-muted">Written by AI${d.model ? ` (${esc(d.model)})` : ''} from the records of this period (${esc(period().toLowerCase())}). Texts of publishers are sent only where their use is confirmed.${d.withheld_sources?.length ? ` Not sent because of their terms: ${esc(d.withheld_sources.join(', '))}.` : ''} Check important statements in the sources.</p>`;
    const askAi = path => getJson(`/api/todays-intelligence/${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...filters(), limit: 40 }) });

    function renderBrief() {
        const b = state.brief, box = $('ti-brief-body');
        if (!box) return;
        const button = $('todays-ai-brief');
        button.disabled = b === 'running';
        button.querySelector('span:last-child').textContent = b && b !== 'running' && !b.error ? 'Write again' : 'Write brief with AI';
        if (!b) box.innerHTML = '<p class="hd-muted">A short summary of this period, with a source for every statement.</p>';
        else if (b === 'running') box.innerHTML = `<p class="hd-muted ti-busy">${icon('progress_activity', 'mantis-spin')} Reading the records of this period</p>`;
        else if (b.error) box.innerHTML = `<div class="hd-alert error">${esc(b.error)}</div>`;
        else box.innerHTML = `<p class="ti-summary">${cited(b.executive_summary, 'button')}</p><div class="ti-brief-grid"><div>${bullets('Priorities', b.priority_items, 'button')}</div><div>${bullets('Watch', b.watchlist, 'button')}</div><div>${steps('Recommended actions', b.recommended_actions, 'button')}</div><div>${steps('Limits', b.caveats, 'button')}</div></div>
            <details class="hd-fold ti-refs"><summary>${icon('chevron_right', 'hd-fold-caret')}<strong>${plural(b.references?.length || 0, 'source')}</strong></summary>${references(b.references)}</details>${origin(b)}`;
        box.querySelectorAll('[data-ti-cite]').forEach(c => c.addEventListener('click', () => { box.querySelector('.ti-refs').open = true; }));
    }
    async function brief() {
        if (!state.data || state.brief === 'running') return;
        const key = state.key;
        state.brief = 'running';
        renderBrief();
        let result;
        try { result = await askAi('ai-brief'); } catch (error) { result = { error: error.message }; window.MantisAIGate?.refresh(); }
        if (state.key !== key) return;
        state.brief = result;
        renderBrief();
        window.MantisAIGate?.apply();
    }
    const REPORT = [['Executive assessment', 'executive_assessment'], ['Key judgments', 'key_judgments'], ['Threat landscape', 'threat_landscape'], ['Vulnerabilities and exploits', 'vulnerability_and_exploit_assessment'], ['Ransomware', 'ransomware_assessment'],
        ['Actors and malware', 'actor_and_malware_assessment'], ['Regions and sectors', 'regional_or_sector_relevance'], ['Priority developments', 'priority_developments'], ['Recommended actions', 'recommended_actions'], ['Collection gaps', 'collection_gaps']];
    const reportText = r => [`# ${r.title}`, r.scope, `Confidence: ${r.confidence}`, ...REPORT.filter(([, k]) => r[k]?.length).map(([title, k]) => `## ${title}\n\n${Array.isArray(r[k]) ? r[k].map(x => `- ${x}`).join('\n') : r[k]}`),
        `## Sources\n\n${(r.references || []).map(x => `${x.n}. ${x.title}${x.source ? ` (${x.source}${x.date ? `, ${x.date.slice(0, 10)}` : ''})` : ''}${x.url ? ` ${x.url}` : ''}`).join('\n')}`].filter(Boolean).join('\n\n');
    async function report() {
        if (!state.data || state.reporting) return;
        const button = $('todays-ai-report');
        if (!state.report) {
            state.reporting = true;
            button.disabled = true;
            button.innerHTML = `${icon('progress_activity', 'mantis-spin')} Writing report`;
            const key = state.key;
            try { const result = await askAi('ai-report'); if (state.key === key) state.report = result; } catch (error) { window.MantisAIGate?.refresh(); return window.showNotification(error.message, 'error'); } finally {
                state.reporting = false; button.disabled = false; button.innerHTML = `${icon('draw')} Create Report`;
            }
            if (!state.report) return;
        }
        const r = state.report;
        const modal = openModal({ title: r.title, body: `<p class="hd-muted">${esc(r.scope)}</p><p><strong>Confidence:</strong> ${esc(r.confidence)}</p>${REPORT.filter(([, k]) => r[k]?.length).map(([title, k]) => Array.isArray(r[k]) ? (['key_judgments', 'priority_developments'].includes(k) ? bullets : steps)(title, r[k]) : `<h4 class="mantis-section">${title}</h4><p>${cited(r[k])}</p>`).join('')}${references(r.references)}${origin(r)}`,
            footer: `<button type="button" class="sigma-btn-secondary" id="ti-report-again">Write again</button><button type="button" class="sigma-btn-secondary" id="ti-report-copy">${icon('content_copy')} Copy</button><button type="button" class="sigma-btn-primary" id="ti-report-save">${icon('download')} Download</button>` });
        modal.classList.add('mantis-modal-wide');
        modal.addEventListener('click', event => { const a = event.target.closest('[data-ti-article]'); if (a) window.ctiOpenArticle(Number(a.dataset.tiArticle)); });
        modal.querySelector('#ti-report-copy').addEventListener('click', async () => window.showNotification(await copyText(reportText(r)) ? 'Report copied' : 'The report could not be copied', 'info'));
        modal.querySelector('#ti-report-save').addEventListener('click', () => { const a = Object.assign(document.createElement('a'), { href: URL.createObjectURL(new Blob([reportText(r)], { type: 'text/markdown' })), download: `mantis-intelligence-report-${state.data.date}.md` }); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); });
        modal.querySelector('#ti-report-again').addEventListener('click', () => { modal.mantisClose(true); state.report = null; report(); });
    }

    // ---- Threat Activity and Research: one list at a time ----
    const chips = list => list.filter(Boolean).slice(0, 4).map(x => `<span class="sigma-card-tag">${esc(x)}</span>`).join(' ');
    const cveButtons = list => (list || []).slice(0, 3).map(c => `<button type="button" class="ti-linkbtn hd-mono" data-ti-cve="${esc(c)}">${esc(c)}</button>`).join(' ') || muted('–');
    const advisoryRows = () => ['regional_certs', 'vendor_advisories', 'github_advisories', 'msrc'].flatMap(k => rowsOf(lane(k)).map(r => ({ ...r, source: r.source || { github_advisories: 'GitHub Advisories', msrc: 'Microsoft MSRC' }[k] }))).sort((a, b) => String(b.published).localeCompare(String(a.published)));
    const malwareRows = () => [...rowsOf(lane('malware_samples')).map(r => ({ name: r.signature || r.file_name || 'Unnamed sample', value: r.sha256, source: 'MalwareBazaar', date: r.first_seen, tags: r.tags })), ...rowsOf(lane('malware_iocs')).map(r => ({ name: r.malware || r.type, value: r.ioc, source: 'ThreatFox', date: r.first_seen, tags: r.tags })),
        ...rowsOf(lane('malware_urls')).map(r => ({ name: r.threat || 'Malicious URL', value: r.url, source: 'URLhaus', date: r.first_seen, tags: r.tags })), ...['feodo', 'sslbl'].flatMap(k => rowsOf(lane(k)).map(r => ({ name: r.name, value: '', source: r.source, date: '', tags: [plural(r.mentions, 'record')] })))];
    const entityRows = () => [...(state.data.mentions?.actors || []).map(r => ({ ...r, type: 'Threat actor' })), ...(state.data.mentions?.malware || []).map(r => ({ ...r, type: 'Malware' }))].sort((a, b) => b.mentions - a.mentions);
    // id: [label, source ids, rows, columns, more: [module, text], total]
    const SECTIONS = {
        threats: {
            vulnerabilities: { label: 'Vulnerabilities', ids: ['nvd', 'kev', 'pocs', 'github_advisories'], rows: () => state.data.priority_cves || [], more: ['poc-index', 'Vulnerability Intel'], note: () => `One row for each CVE, merged from every source. ${source('nvd').count > 200 ? `NVD published ${number(source('nvd').count)} CVEs in this period; the newest 200 are considered.` : ''}`,
                cols: [['CVE', c => `<button type="button" class="ti-linkbtn hd-mono" data-ti-cve="${esc(c.cve)}">${esc(c.cve)}</button>`, 155], ['Summary', c => `<p class="vi-summary" data-ai-source="cti_articles">${esc(plainText(c.title))}</p>`], ['Severity', c => severity(c.severity), 110], ['EPSS', c => c.epss ? `${(c.epss * 100).toFixed(1)}%` : muted('–'), 80], ['Exploitation', c => c.kev_date ? badge('high', 'Known Exploited', `Since ${c.kev_date}`) : c.poc_count ? 'Exploit code' : muted('–'), 145], ['Reported by', c => esc(c.sources.join(', ')), 230], ['Latest', c => esc(day(c.date)), 120]] },
            ransomware: { label: 'Ransomware', ids: ['ransomlook', 'ransomware.live'], rows: () => rowsOf(state.data.ransomware), total: () => state.data.ransomware.total, more: ['ransom-overview', 'Ransomware Intelligence'], note: () => 'Claims from leak sites. They are not verified.', chart: ['Claims by group', () => Object.entries(state.data.ransomware.groups || {}).slice(0, 8)],
                cols: [['Victim', v => titleCell(esc(v.name), v.website)], ['Group', v => esc(v.group || 'Unknown'), 170], ['Country', v => countries(v.country || 'Unknown'), 150], ['Sector', v => esc(v.sector || 'Unknown'), 200], ['Source', v => esc(v.source), 150], ['Reported', v => esc(when(v.discovered)), 180]] },
            breaches: { label: 'Breaches', ids: ['breaches'], rows: () => rowsOf(lane('breaches')), total: () => lane('breaches').total, more: ['breach-watcher', 'Breach Monitoring'], note: () => lane('breaches').ransomware_overlap ? `${plural(lane('breaches').ransomware_overlap, 'report')} also ${lane('breaches').ransomware_overlap === 1 ? 'appears' : 'appear'} as ransomware claims.` : '',
                cols: [['Organization', b => titleCell(link(b.url, b.organization || b.title), b.title)], ['Actor', b => esc(b.actor || 'Not named'), 160], ['Country', b => countries(b.country || 'Unknown'), 140], ['Status', b => verification(b.verification) + (b.ransomware_group ? ` ${muted(`Claimed by ${b.ransomware_group}`)}` : ''), 200], ['Source', b => esc((b.sources?.length ? b.sources : [b.source]).join(', ')), 170], ['Reported', b => esc(day(b.published)), 120]] },
            telegram: { label: 'Telegram', ids: ['telegram_monitor'], rows: () => rowsOf(lane('telegram_monitor')), total: () => lane('telegram_monitor').total, more: ['tg-channel-mon', 'Telegram Monitoring'],
                cols: [['Channel', m => titleCell(esc(m.channel_title), m.channel_username ? `@${m.channel_username.replace(/^@/, '')}` : ''), 220], ['Message', m => `<p class="vi-summary" data-ai-source="cti_articles">${esc(plainText(m.summary)) || 'Media only'}</p>`], ['Attachment', m => m.file_name ? esc(m.file_name) : muted('–'), 200], ['Target', m => m.matched_targets?.length ? badge('high', m.matched_targets.join(', ')) : muted('–'), 150], ['Sent', m => esc(when(m.published)), 180]] },
            social: { label: 'Social indicators', ids: ['tweetfeed'], rows: () => rowsOf(lane('tweetfeed')), total: () => lane('tweetfeed').total, note: () => 'Indicators posted by researchers on social media. They are leads, not verdicts.', extra: socialExtra,
                cols: [['Indicator', r => r.value ? `<button type="button" class="ti-linkbtn hd-mono ti-ioc" data-ti-ioc="${esc(r.value)}" title="Prefill in IOC Search">${esc(window.MantisUtils.defangIoc(r.value))}</button>` : muted('–')], ['Type', r => esc(r.type), 90], ['Tags', r => chips(r.tags || []) || muted('–'), 320], ['Posted by', r => esc((r.users || []).slice(0, 2).map(u => `@${String(u.username || u.user || u).replace(/^@/, '')}`).join(', ')) || muted('–'), 180], ['First seen', r => esc(when(r.first_seen)), 180]] },
            honeypots: { label: 'Honeypots', ids: ['netapi_compromised'], rows: () => rowsOf(lane('netapi_compromised')), total: () => lane('netapi_compromised').all_attacks_count || rowsOf(lane('netapi_compromised')).length, extra: honeypotExtra, chart: ['Attacking IP addresses by attack', () => rowsOf(lane('netapi_compromised')).slice(0, 8).map(a => [a.name, a.unique_ips])],
                cols: [['Attack', a => titleCell(esc(a.name), a.category)], ['Attacking IPs', a => number(a.unique_ips), 130, 'hd-num'], ['CVEs', a => cveButtons(a.cves), 260], ['ATT&CK', a => (a.mitre || []).slice(0, 3).map(m => `<a class="tgm-link hd-mono" href="https://attack.mitre.org/techniques/${encodeURIComponent(m).replace('.', '/')}/" target="_blank" rel="noopener noreferrer">${esc(m)}</a>`).join(' ') || muted('–'), 190], ['Sample IP', a => a.sample_ips?.[0] ? `<button type="button" class="ti-linkbtn hd-mono netapi-nav-ip" data-ip="${esc(a.sample_ips[0])}" title="Look up in IOC Search">${esc(a.sample_ips[0])}</button>` : muted('–'), 150], ['Last seen', a => esc(when(a.last_seen)), 180]] },
            malware: { label: 'Malware', ids: ['malware_samples', 'malware_iocs', 'malware_urls', 'feodo', 'sslbl'], rows: malwareRows, total: () => ['malware_samples', 'malware_iocs', 'malware_urls'].reduce((n, k) => n + (lane(k).total || 0), 0) + ['feodo', 'sslbl'].reduce((n, k) => n + rowsOf(lane(k)).length, 0),
                cols: [['Name', m => `<strong>${esc(m.name)}</strong>`, 240], ['Indicator', m => m.value ? `<button type="button" class="ti-linkbtn hd-mono ti-ioc" data-ti-ioc="${esc(m.value)}" title="Prefill in IOC Search">${esc(window.MantisUtils.defangIoc(m.value))}</button>` : muted('–')], ['Tags', m => chips(m.tags || []) || muted('–'), 280], ['Source', m => esc(m.source), 140], ['First seen', m => esc(when(m.date)), 180]] },
            malicious_packages: { label: 'Malicious packages', ids: ['osv_malicious'], rows: () => rowsOf(lane('osv_malicious')), total: () => lane('osv_malicious').total, more: ['osv-malicious', 'Malicious Packages'], note: () => 'Local OSV Malicious Packages advisories. Source-reported supply-chain advisories.',
                cols: [['Package', p => titleCell(link(p.url, p.package || p.id), p.summary)], ['Ecosystem', p => esc(p.ecosystem || 'Unknown'), 120], ['Advisory', p => `<span class="hd-mono">${esc(p.id)}</span>${p.is_withdrawn ? ` ${badge('neutral', 'Withdrawn')}` : ''}`, 180], ['Updated', p => esc(day(p.published)), 130]] },
            aof_intel: { label: 'AOF Intelligence', ids: ['offensive_ai_intel'], rows: () => rowsOf(lane('offensive_ai_intel')), total: () => lane('offensive_ai_intel').total, more: ['offensive-ai', 'AOF Intelligence'], note: () => 'Local AOF Intelligence curated incidents (MIT license).',
                cols: [['Incident', a => titleCell(link(a.url, a.title), a.summary)], ['Actor / Tool', a => esc([a.actor, a.framework].filter(Boolean).join(' · ') || 'Not stated'), 200], ['Date', a => esc(day(a.published)), 130]] },
            agents: { label: 'Exposed AI agents', ids: ['exposed_agents'], rows: () => rowsOf(lane('exposed_agents')), total: () => lane('exposed_agents').total, note: () => { const a = lane('exposed_agents'); return a.hosts_active ? `The tracker lists ${number(a.hosts_active)} active hosts in total, data of ${day(a.ref_day)}. An exposed console does not identify an attacker.` : ''; },
                cols: [['Change', a => link(a.url, a.title)], ['Detail', a => esc(a.summary), 380], ['Date', a => esc(day(a.published)), 130]] },
        },
        research: {
            articles: { label: 'Articles', ids: ['cti'], rows: () => rowsOf(state.data.cti), total: () => state.data.cti.total, more: ['cti', 'CTI Articles'], note: () => 'General news and repeated stories are left out.',
                cols: [['Article', a => `<button type="button" class="ti-linkbtn" data-ti-article="${Number(a.id)}">${esc(a.title)}</button><p class="vi-summary" data-ai-source="cti_articles">${esc(plainText(a.excerpt))}</p>`], ['Publisher', a => esc(a.source), 200], ['CVEs', a => cveButtons([...new Set(a.cves || [])]), 200], ['Published', a => esc(day(a.published)), 130]] },
            advisories: { label: 'Advisories', ids: ['regional_certs', 'vendor_advisories', 'github_advisories', 'msrc'], rows: advisoryRows, total: () => ['regional_certs', 'vendor_advisories', 'github_advisories', 'msrc'].reduce((n, k) => n + (lane(k).total || 0), 0),
                cols: [['Advisory', a => titleCell(link(a.url, a.title), plainText(a.summary || (a.packages || []).join(', ')))], ['Issued by', a => esc(a.source), 220], ['Severity', a => severity(a.severity), 110], ['CVEs', a => cveButtons(a.cves?.length ? a.cves : /^CVE-/.test(a.cve || '') ? [a.cve] : []), 200], ['Published', a => esc(day(a.published)), 130]] },
            news: { label: 'News', ids: ['security_news'], rows: () => rowsOf(lane('security_news')), total: () => lane('security_news').total, note: () => lane('security_news').note,
                cols: [['Story', a => titleCell(link(a.url, a.title), plainText(a.summary))], ['Publisher', a => esc(a.source), 200], ['Published', a => esc(day(a.published)), 130]] },
            community: { label: 'OTX pulses', ids: ['community'], rows: () => rowsOf(lane('community')), total: () => lane('community').total,
                cols: [['Pulse', a => link(a.url, a.title)], ['Author', a => esc(a.author), 180], ['Tags', a => chips(a.tags || []) || muted('–'), 320], ['Created', a => esc(day(a.created)), 130]] },
            entities: { label: 'Actors and malware', ids: ['cti'], rows: entityRows, note: () => 'Names found in article titles and summaries. Malware feeds are added where they are set up.',
                cols: [['Name', e => `<strong>${esc(e.name)}</strong>`, 240], ['Type', e => esc(e.type), 130], ['Articles', e => (e.articles || []).slice(0, 3).map(a => `<button type="button" class="ti-linkbtn" data-ti-article="${Number(a.id)}">${esc(a.title)}</button>`).join('<br>') || muted('Only in malware feeds')], ['Mentions', e => number(e.mentions), 100, 'hd-num'], ['', e => `<div class="hd-action-row"><button type="button" class="sigma-btn-secondary hd-small" data-ti-open="${e.type === 'Malware' ? 'malware' : 'threat-actors'}" data-ti-query="${esc(e.name)}">Open profile</button><button type="button" class="sigma-btn-secondary hd-small" data-ti-open="cti" data-ti-query="${esc(e.name)}">Articles</button></div>`, 210]] },
        },
    };
    function socialExtra() {
        const t = lane('tweetfeed'), campaigns = (t.campaigns || []).slice(0, 6), people = (t.contributors || []).slice(0, 6);
        return `${campaigns.length ? `<div class="ti-cards">${campaigns.map(c => `<section class="sigma-panel"><strong>${esc(c.name)}</strong><p class="vi-summary" data-ai-source="cti_articles">${esc(c.context || 'No description')}</p><small class="hd-muted">${join(plural(c.ioc_count, 'indicator'), c.targeted_sector, inCountry(c.targeted_country), c.last_seen && `last seen ${day(c.last_seen)}`)}</small></section>`).join('')}</div>` : ''}
            ${people.length ? `<p class="hd-muted">Most active reporters (${esc({ today: 'today', week: 'past 7 days', month: 'past 30 days' }[t.contributors_window] || 'recently')}): ${people.map(p => `@${esc(p.user || p.username)} (${number(p.iocs || p.count)})`).join(', ')}</p>` : ''}`;
    }
    function honeypotExtra() {
        const n = lane('netapi_compromised'), list = (title, items) => items.length ? `<div><h4>${title}</h4><p>${items.join(', ')}</p></div>` : '';
        const facts = [['Attacking IP addresses', n.unique_attacking_ips], ['Not seen before', n.newly_observed_ips], ['Returning', n.returning_active_ips], ['Attack types', n.all_attacks_count]];
        const sync = canAdminRefresh() ? `<button type="button" class="sigma-btn-secondary hd-small" id="ti-netapi-sync">${icon('sync')} Synchronize NetAPI</button>` : '';
        if (!n.unique_attacking_ips) return `<p>${sync}</p>`;
        return `<div class="ti-facts">${facts.map(([k, v]) => `<div><span class="hd-muted">${k}</span><strong>${number(v)}</strong></div>`).join('')}</div>
            <p class="hd-muted">${esc(n.coverage_disclosure || '')} Attempts seen by honeypots do not confirm a compromise. Data: ${link('https://netapi.com/compromised-ips/', 'NetAPI Nightwatch')} (CC BY 4.0), synchronized ${esc(when(n.last_sync_at || n.feed_updated_at))}. ${sync}</p>
            <details class="sigma-panel hd-fold"><summary>${icon('chevron_right', 'hd-fold-caret')}<strong>Origins, categories and CVEs</strong></summary><div class="hd-fold-grid ti-breakdown">
                ${list('Countries', (n.top_countries || []).slice(0, 10).map(c => `${countries(c.country)} (${number(c.unique_ips)})`))}${list('Networks', (n.top_asns || []).slice(0, 8).map(a => `AS${esc(a.asn)} ${esc(a.as_name)} (${number(a.unique_ips)})`))}
                ${list('Categories', (n.classifications || []).map(c => `${esc(c.label)} (${number(c.unique_ips)})`))}${list('Threat families', (n.malware_families || []).slice(0, 12).map(f => esc(f.name || f.family || f)))}${list('CVEs targeted', (n.cves || []).slice(0, 16).map(c => `<button type="button" class="ti-linkbtn hd-mono" data-ti-cve="${esc(c.cve)}">${esc(c.cve)}</button> (${number(c.unique_ips)})`))}</div></details>`;
    }

    function renderSection() {
        const all = SECTIONS[state.tab], id = state.section[state.tab], s = all[id], rows = s.rows(), total = s.total ? s.total() || 0 : rows.length, from = (state.page - 1) * PAGE, box = $('todays-intel-content');
        applyAiRule(box, id);
        const count = x => { const t = x.total ? x.total() || 0 : x.rows().length; return t ? number(t) : x.ids.map(source).every(q => ['not_configured', 'skipped'].includes(q.status)) ? '' : '0'; };
        const chart = s.chart && s.chart[1]();
        box.innerHTML = `<div class="mantis-tabs ti-switch" role="group" aria-label="${TABS[state.tab][0]}">${Object.entries(all).map(([key, x]) => `<button type="button" class="${key === id ? 'active' : ''}" aria-pressed="${key === id}" data-ti-section="${key}">${x.label}<small>${count(x)}</small></button>`).join('')}</div>
            <div class="ti-list-head"><p class="hd-muted">${esc(s.note?.() || '')}</p>${s.more ? `<button type="button" class="ti-all" data-ti-open="${s.more[0]}">Open ${s.more[1]} ${icon('chevron_right')}</button>` : ''}</div>
            ${chart?.length > 1 ? `<section class="dc-panel ti-chart"><h4>${s.chart[0]}</h4><div class="dc-chart" id="ti-chart"></div></section>` : ''}${s.extra?.() || ''}
            ${rows.length ? `<div class="hd-table-wrap"><table class="hd-table ti-table"><colgroup>${s.cols.map(c => `<col ${c[2] ? `style="width:${c[2]}px"` : ''}>`).join('')}</colgroup><thead><tr>${s.cols.map(c => `<th class="${c[3] || ''}">${esc(c[0])}</th>`).join('')}</tr></thead><tbody>${rows.slice(from, from + PAGE).map(r => `<tr>${s.cols.map(c => `<td class="${c[3] || ''}">${c[1](r)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`
            : stateHtml('search', 'Nothing to show', emptyText(s.ids, value('keyword') ? 'No record matches the search.' : 'No records in this period.'), s.ids.map(source).some(q => q.status === 'not_configured') && s.ids[0] !== 'telegram_monitor' ? '<button type="button" class="sigma-btn-secondary hd-small" id="ti-api-keys">Open API Keys</button>' : '')}`;
        if (chart?.length > 1) window.MantisCharts.bar($('ti-chart'), { horizontal: true, labels: chart.map(c => c[0]), datasets: [{ label: s.chart[0], data: chart.map(c => c[1]) }] });
        window.renderPager($('ti-pager'), { page: state.page, pageSize: PAGE, total: rows.length, noun: total > rows.length ? `newest records (${number(total)} in this period)` : 'records', onGo: page => { state.page = page; renderSection(); box.querySelector('.hd-table-wrap').scrollIntoView({ block: 'start' }); } });
        if (rows.length <= PAGE && total <= rows.length) $('ti-pager').style.display = 'none';
    }

    // ---- Sources ----
    function renderSources() {
        const d = state.data, order = { error: 0, partial: 1, stale: 1, not_synced: 2, ok: 3, empty: 3, skipped: 4, not_configured: 5 }, groups = ['Vulnerabilities', 'Threat activity', 'Malware', 'Research'];
        const list = [...d.sources].sort((a, b) => order[a.status] - order[b.status] || groups.indexOf(a.group) - groups.indexOf(b.group));
        const syncAllowed = canAdminRefresh();
        applyAiRule($('todays-intel-content'));
        $('todays-intel-content').innerHTML = `<div class="ti-list-head"><p class="hd-muted">Period: ${esc(period().toLowerCase())}. Collected ${esc(when(d.generated_at))}. “No records” means that the source answered and had nothing for this period.</p><button type="button" class="sigma-btn-secondary hd-small" id="ti-api-keys">Open API Keys</button></div>
            <div class="hd-table-wrap"><table class="hd-table ti-table ti-sources-table" style="min-width:0;width:100%"><colgroup><col style="width:18%"><col style="width:12%"><col style="width:13%"><col style="width:14%"><col style="width:15%"><col style="width:28%"></colgroup><thead><tr><th>Source</th><th>Used for</th><th>Status</th><th>In This Period</th><th>Latest</th><th>Details</th></tr></thead><tbody>${list.map(s => `<tr><td><strong>${esc(s.name)}</strong></td><td>${esc(s.group)}</td><td>${badge(STATUS[s.status][1], STATUS[s.status][0])}</td>
                <td>${s.count === null || ['error', 'not_configured', 'not_synced', 'skipped'].includes(s.status) ? muted('No information') : `${number(s.count)} ${esc(s.unit)}`}</td><td>${s.latest ? esc(when(s.latest)) : muted('–')}</td><td class="hd-muted">${esc(s.detail)}${s.id === 'netapi_compromised' && syncAllowed ? ` <button type="button" class="sigma-btn-secondary hd-small" id="ti-netapi-sync">${icon('sync')} Synchronize</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`;
    }
    async function syncNetapi(button) {
        if (!canAdminRefresh()) {
            window.showNotification('Administrator role is required to synchronize shared NetAPI data.', 'info');
            return;
        }
        button.disabled = true;
        button.innerHTML = `${icon('progress_activity', 'mantis-spin')} Synchronizing`;
        try { await getJson('/api/feeds/netapi/refresh?feed_id=netapi_ip_active&force=true', { method: 'POST' }); await load(false, { localRefresh: true }); } catch (error) { window.showNotification(error.message, 'error'); render(); }
    }

    window.openTodaysIntel = () => { build(); render(); load(); };
})();

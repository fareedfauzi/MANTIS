// Country Threat Landscape (CTL) & Industry Intelligence Dossiers.
// Local-first country & industry workspaces consolidating MANTIS local stores.
(function () {
    const { escapeHtml: esc, icon, formatDate, safeUrl, stateHtml, getJson, showProgress } = window.MantisUtils;
    const $ = id => document.getElementById(id);
    const number = value => Number(value || 0).toLocaleString();
    const plural = (n, word) => `${number(n)} ${word}${Number(n) === 1 ? '' : 's'}`;
    const post = (url, body) => getJson(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });

    const COV_LABELS = {
        available: 'Available',
        zero_in_window: 'Zero in window',
        stale: 'Stale',
        not_synced: 'Not synced',
        not_configured: 'Opt-in / Not configured',
        unavailable: 'Unavailable',
    };

    const PREF_RECENT = 'mantis_ctl_recent';
    const PREF_FAVS = 'mantis_ctl_favorites';
    const PREF_IND_LAYOUT = 'mantis_ind_layout';

    const readList = key => {
        try { const v = JSON.parse(localStorage.getItem(key) || '[]'); return Array.isArray(v) ? v : []; } catch (_) { return []; }
    };
    const writeList = (key, arr) => { try { localStorage.setItem(key, JSON.stringify(arr)); } catch (_) {} };

    const state = {
        view: 'country', // 'country' | 'industry'
        days: 30,
        // Country Directory & Profile
        ctlIndex: null,
        ctlDetail: null,
        selectedCode: '',
        dirRegion: '',
        dirSort: 'name',
        activeLane: 'overview',
        ctlPage: 1,
        ctlPageSize: 25,
        ctlQuery: '',
        ctlSource: '',
        ctlRole: '',
        ctlIndustry: '',
        includeCases: false,
        expandedIds: new Set(),
        favorites: new Set(readList(PREF_FAVS)),
        recent: readList(PREF_RECENT),
        // Industry Directory & Profile
        indData: null,
        indDetail: null,
        indLayout: localStorage.getItem(PREF_IND_LAYOUT) === 'table' ? 'table' : 'catalog',
        indTab: 'overview',
        indArtQuery: '',
        indArtSource: '',
        indArtSort: 'newest',
        indArtPage: 1,
        indBriefState: 'ready', // ready | generating | completed | failed
        indBriefHtml: '',
        tagging: false,
        request: 0,
    };

    const defang = val => String(val || '').replace(/^https?:\/\//i, m => m.replace(/http/i, 'hxxp')).replace(/\./g, '[.]');

    const flagFont = document.createElement('canvas').getContext('2d');
    if (flagFont) flagFont.font = '24px "Segoe UI Emoji", "Apple Color Emoji", "Noto Color Emoji", sans-serif';
    function flagEmblem(code, large = false) {
        const cc = String(code || '').toUpperCase();
        if (!/^[A-Z]{2}$/.test(cc)) return '';
        const flag = String.fromCodePoint(...[...cc].map(letter => 0x1f1e6 + letter.charCodeAt(0) - 65));
        if (!flagFont || flagFont.measureText(flag).width >= [...flag].reduce((sum, glyph) => sum + flagFont.measureText(glyph).width, 0)) return '';
        return `<span class="ctl-flag-emblem${large ? ' lg' : ''}" aria-hidden="true">${flag}</span>`;
    }

    const labelValue = value => String(value || '').replaceAll('_', ' ').replace(/^./, letter => letter.toUpperCase());

    function industryIcon(name) {
        const n = String(name || '').toLowerCase();
        if (n.includes('finan') || n.includes('bank')) return 'account_balance';
        if (n.includes('health') || n.includes('med')) return 'shield';
        if (n.includes('gov') || n.includes('defense') || n.includes('public')) return 'gavel';
        if (n.includes('energy') || n.includes('util')) return 'bolt';
        if (n.includes('tech') || n.includes('software') || n.includes('telecom')) return 'dns';
        if (n.includes('edu')) return 'apartment';
        if (n.includes('retail') || n.includes('commerce')) return 'payments';
        if (n.includes('transport') || n.includes('aviation') || n.includes('maritime')) return 'public';
        if (n.includes('manufact')) return 'factory';
        return 'domain';
    }

    function recordRecent(code, name) {
        const cc = String(code || '').toUpperCase();
        if (!cc) return;
        state.recent = [{ code: cc, name: name || cc }, ...state.recent.filter(x => x.code !== cc)].slice(0, 6);
        writeList(PREF_RECENT, state.recent);
    }

    function toggleFavorite(code) {
        const cc = String(code || '').toUpperCase();
        if (!cc) return;
        if (state.favorites.has(cc)) state.favorites.delete(cc);
        else state.favorites.add(cc);
        writeList(PREF_FAVS, [...state.favorites]);
    }

    function renderExpandableCoverage(coverage, caveat, generatedAt) {
        const list = coverage || [];
        const avail = list.filter(c => c.status === 'available' || c.status === 'zero_in_window').length;
        const stale = list.filter(c => c.status === 'stale').length;
        const unsynced = list.filter(c => c.status === 'not_synced' || c.status === 'unavailable').length;
        const optIn = list.filter(c => c.status === 'not_configured').length;
        return `<details class="ctl-cov-box">
            <summary class="ctl-cov-summary">
                <span class="ctl-cov-summary-left">
                    ${icon('chevron_right', 'ctl-cov-chevron')}
                    <strong>Intelligence Coverage</strong>
                    <span class="ctl-cov-pill ok">${avail} available</span>
                    ${stale ? `<span class="ctl-cov-pill warn">${stale} stale</span>` : ''}
                    ${unsynced ? `<span class="ctl-cov-pill neutral">${unsynced} not synced or unavailable</span>` : ''}
                    ${optIn ? `<span class="ctl-cov-pill neutral">${optIn} optional</span>` : ''}
                </span>
                <span class="hd-muted">Aggregated ${esc(formatDate(generatedAt) || generatedAt || 'locally')}</span>
            </summary>
            <div class="ctl-cov-panel" tabindex="0" role="region" aria-label="Intelligence source coverage">
                <p class="ctl-cov-disclaimer">${esc(caveat || 'Counts reflect available local sources.')}</p>
                <ul class="ctl-source-list">${list.map(c => `<li>
                    <strong>${esc(c.label)}</strong>
                    <span class="hd-muted">${esc(COV_LABELS[c.status] || labelValue(c.status))}
                    ${['available', 'zero_in_window', 'stale'].includes(c.status) ? `<span class="ctl-source-meta">${plural(c.count || 0, 'record')}</span>` : ''}
                    ${c.last_updated ? `<time class="ctl-source-meta hd-mono">${esc(formatDate(c.last_updated) || c.last_updated)}</time>` : ''}</span>
                    <p>${esc([c.note, c.restricted ? 'Sharing restrictions apply.' : ''].filter(Boolean).join(' '))}</p>
                </li>`).join('')}</ul>
            </div>
        </details>`;
    }

    function build() {
        const pane = $('intel-reports-pane');
        if (!pane || pane.dataset.ready) return;
        pane.dataset.ready = '1';
        pane.innerHTML = `
            <div class="ctl-workspace">
                <header class="page-header ctl-top-header">
                    <div class="page-header-main">
                        <div class="page-header-title-row">${icon('public', 'page-header-icon')}<h1 class="page-header-title">Country Threat Landscape</h1></div>
                        <p class="page-header-description">Local-first country &amp; industry intelligence dossiers across MANTIS datasets.</p>
                    </div>
                    <div class="page-header-actions">
                        <div class="ctl-primary-tabs" role="tablist" aria-label="Intelligence workspace">
                            <button type="button" class="ctl-primary-tab" role="tab" data-ir-view="country" aria-selected="true">${icon('public')}<span>Countries</span></button>
                            <button type="button" class="ctl-primary-tab" role="tab" data-ir-view="industry" aria-selected="false">${icon('domain')}<span>Industries</span></button>
                        </div>
                    </div>
                </header>

                <div id="ir-error" class="hd-alert error" role="alert" hidden></div>

                <!-- Countries Directory -->
                <div id="ctl-index-pane">
                    <div id="ctl-quick-pins" class="ctl-quick-pins" hidden></div>
                    <div id="ctl-dir-coverage"></div>
                    <div class="ctl-shell">
                        <div class="ctl-toolbar">
                            <label class="ctl-search">${icon('search')}<input type="search" id="ctl-dir-search" placeholder="Search country name, ISO code, or region…" aria-label="Search countries" autocomplete="off"></label>
                            <select id="ctl-region-filter" class="ctl-select" aria-label="Filter by region"><option value="">All regions</option></select>
                            <select id="ctl-dir-sort" class="ctl-select" aria-label="Sort countries">
                                <option value="name">Sort: Country name</option>
                                <option value="victimology">Sort: Victimology</option>
                                <option value="targeting">Sort: Campaign targeting</option>
                                <option value="origin">Sort: Actor origin</option>
                                <option value="research">Sort: Research</option>
                                <option value="infrastructure">Sort: Infrastructure geo</option>
                            </select>
                            <select id="ctl-period" class="ctl-select" aria-label="Reporting period">
                                <option value="7">Last 7 days</option>
                                <option value="30" selected>Last 30 days</option>
                                <option value="90">Last 90 days</option>
                                <option value="365">Last 12 months</option>
                                <option value="0">All available</option>
                            </select>
                            <button type="button" id="ctl-refresh-dir" class="btn-secondary df-tool-btn">${icon('refresh')} Refresh Local</button>
                        </div>
                        <div id="ctl-dir-list"></div>
                    </div>
                </div>

                <!-- Country Dossier Profile -->
                <div id="ctl-detail-pane" hidden></div>

                <!-- Industries Directory -->
                <div id="ir-index" hidden>
                    <div class="ctl-metrics-strip">
                        <div class="ctl-metric-card"><span class="ctl-metric-label">CTI Articles</span><strong class="ctl-metric-val" id="ir-articles">—</strong><span class="ctl-metric-sub">In selected window</span></div>
                        <div class="ctl-metric-card"><span class="ctl-metric-label">Classified</span><strong class="ctl-metric-val" id="ir-tagged">—</strong><span class="ctl-metric-sub">Industry-tagged articles</span></div>
                        <div class="ctl-metric-card"><span class="ctl-metric-label">Awaiting Classification</span><strong class="ctl-metric-val" id="ir-pending">—</strong><span class="ctl-metric-sub">Explicit analyst action</span></div>
                        <div class="ctl-metric-card"><span class="ctl-metric-label">Industries Found</span><strong class="ctl-metric-val" id="ir-found">—</strong><span class="ctl-metric-sub">Canonical sectors</span></div>
                    </div>
                    <div id="ir-progress" class="hd-page-progress" hidden></div>
                    <div class="ctl-shell">
                        <div class="ctl-toolbar">
                            <label class="ctl-search">${icon('search')}<input type="search" id="ir-search" placeholder="Search industries…" aria-label="Search industries" autocomplete="off"></label>
                            <select id="ir-sort" class="ctl-select" aria-label="Order"><option value="articles">Sort: Most articles</option><option value="name">Sort: Industry name</option></select>
                            <select id="ir-period" class="ctl-select" aria-label="Period"><option value="30">Last 30 days</option><option value="90">Last 90 days</option><option value="365">Last 12 months</option></select>
                            <div class="df-segmented" role="group" aria-label="Industry layout">
                                <button type="button" class="df-seg-btn ${state.indLayout === 'catalog' ? 'active' : ''}" data-ir-layout="catalog" aria-pressed="${String(state.indLayout === 'catalog')}">${icon('grid_view')}<span>Catalog</span></button>
                                <button type="button" class="df-seg-btn ${state.indLayout === 'table' ? 'active' : ''}" data-ir-layout="table" aria-pressed="${String(state.indLayout === 'table')}">${icon('list')}<span>Table</span></button>
                            </div>
                            <button type="button" id="ir-tag" class="btn-secondary df-tool-btn" data-ir-tag="1">${icon('auto_awesome')} <span>Classify</span></button>
                        </div>
                        <div style="padding:7px 14px;border-bottom:1px solid var(--ctl-border);font-size:.74rem;color:var(--ctl-muted);" id="ir-note"></div>
                        <div id="ir-list"></div>
                    </div>
                </div>

                <!-- Industry Dossier Profile -->
                <div id="ir-detail" hidden></div>
            </div>
        `;

        pane.addEventListener('click', event => {
            const at = sel => event.target.closest(sel);
            if (at('[data-ir-view]')) return show(at('[data-ir-view]').dataset.irView);
            if (at('#ctl-refresh-dir')) return loadCtlIndex();
            if (at('[data-ctl-fav]')) {
                event.stopPropagation();
                toggleFavorite(at('[data-ctl-fav]').dataset.ctlFav);
                if (state.selectedCode) renderCountryDetail();
                else renderCtlIndex();
                return;
            }
            if (at('[data-ctl-open]')) {
                const code = at('[data-ctl-open]').dataset.ctlOpen;
                state.view = 'country';
                openCountry(code);
                return;
            }
            if (at('[data-ctl-back]')) {
                state.selectedCode = '';
                state.ctlDetail = null;
                $('ctl-detail-pane').hidden = true;
                $('ctl-index-pane').hidden = false;
                renderCtlIndex();
                return;
            }
            if (at('[data-ctl-refresh]')) return loadCountryDetail();
            if (at('[data-ctl-lane]')) {
                state.activeLane = at('[data-ctl-lane]').dataset.ctlLane;
                state.ctlPage = 1;
                renderCountryDetail();
                return;
            }
            if (at('[data-ctl-expand]')) {
                const rid = at('[data-ctl-expand]').dataset.ctlExpand;
                if (state.expandedIds.has(rid)) state.expandedIds.delete(rid);
                else state.expandedIds.add(rid);
                renderCountryDetail();
                return;
            }
            if (at('[data-ctl-pivot]')) {
                const btn = at('[data-ctl-pivot]');
                return runPivot(btn.dataset.ctlPivot, btn.dataset.ctlQuery || '', btn.dataset.ctlIndicator || '');
            }
            if (at('[data-ctl-case]')) return promoteRecordToCase(at('[data-ctl-case]').dataset.ctlCase);
            if (at('[data-ctl-page]')) {
                state.ctlPage = Math.max(1, Number(at('[data-ctl-page]').dataset.ctlPage) || 1);
                return loadCountryDetail();
            }
            // Industry actions
            if (at('[data-ir-layout]')) {
                state.indLayout = at('[data-ir-layout]').dataset.irLayout === 'table' ? 'table' : 'catalog';
                try { localStorage.setItem(PREF_IND_LAYOUT, state.indLayout); } catch (_) {}
                pane.querySelectorAll('[data-ir-layout]').forEach(b => {
                    const on = b.dataset.irLayout === state.indLayout;
                    b.classList.toggle('active', on);
                    b.setAttribute('aria-pressed', String(on));
                });
                renderIndustryList();
                return;
            }
            if (at('[data-ir-tag]')) return classify();
            if (at('[data-ir-brief]')) return brief();
            if (at('[data-ir-back]')) {
                state.indDetail = null;
                $('ir-detail').hidden = true;
                $('ir-index').hidden = false;
                return;
            }
            if (at('[data-ir-dtab]')) {
                state.indTab = at('[data-ir-dtab]').dataset.irDtab;
                renderIndustryDetailBody();
                return;
            }
            if (at('[data-ir-cite]')) {
                const ref = $(`ir-ref-${at('[data-ir-cite]').dataset.irCite}`);
                ref?.scrollIntoView({ block: 'center' });
                return ref?.querySelector('a')?.focus();
            }
            if (at('[data-ir-art-page]')) {
                state.indArtPage = Math.max(1, Number(at('[data-ir-art-page]').dataset.irArtPage) || 1);
                renderIndustryDetailBody();
                return;
            }
            if (at('[data-ir-open]')) {
                openIndustryDetail(at('[data-ir-open]').dataset.irOpen);
            }
        });

        $('ctl-dir-search').addEventListener('input', renderCtlDirectory);
        $('ctl-region-filter').addEventListener('change', e => { state.dirRegion = e.target.value; renderCtlDirectory(); });
        $('ctl-dir-sort').addEventListener('change', e => { state.dirSort = e.target.value; renderCtlDirectory(); });
        $('ctl-period').addEventListener('change', e => { state.days = Number(e.target.value); loadCtlIndex(); });
        ['ir-search', 'ir-sort'].forEach(id => $(id).addEventListener('input', renderIndustryList));
        $('ir-period').addEventListener('change', e => { state.days = Number(e.target.value) || 30; loadIndustries(); });
    }

    function fail(error) {
        const el = $('ir-error');
        if (!el) return;
        el.hidden = !error;
        el.textContent = error ? (error.message || String(error)) : '';
    }

    function show(view) {
        state.view = view;
        fail();
        document.querySelectorAll('[data-ir-view]').forEach(b => {
            const on = b.dataset.irView === view;
            b.classList.toggle('active', on);
            b.setAttribute('aria-selected', String(on));
        });
        const isCountry = view === 'country';
        $('ctl-index-pane').hidden = !isCountry || Boolean(state.selectedCode);
        $('ctl-detail-pane').hidden = !isCountry || !state.selectedCode;
        $('ir-index').hidden = isCountry || Boolean(state.indDetail);
        $('ir-detail').hidden = isCountry || !state.indDetail;
        if (isCountry) {
            if (state.selectedCode) loadCountryDetail();
            else loadCtlIndex();
        } else {
            loadIndustries();
        }
    }

    // ---- Country Directory ----
    async function loadCtlIndex() {
        const request = ++state.request;
        fail();
        $('ctl-dir-list').innerHTML = stateHtml('loading', 'Aggregating local country intelligence');
        try {
            const data = await getJson(`/api/intel-reports/landscape?days=${encodeURIComponent(state.days)}`);
            if (request !== state.request) return;
            state.ctlIndex = data;
            renderCtlIndex();
        } catch (err) {
            if (request === state.request) {
                $('ctl-dir-list').innerHTML = stateHtml('error', 'Country Threat Landscape could not be loaded', err.message);
            }
        }
    }

    function renderQuickPins() {
        const box = $('ctl-quick-pins');
        if (!box) return;
        const d = state.ctlIndex;
        const nameByCode = new Map(((d && d.all_countries) || []).map(c => [c.code, c.name]));
        const favChips = [...state.favorites].map(code => `<button type="button" class="ctl-pin-chip" data-ctl-open="${esc(code)}">${icon('star')} ${esc(nameByCode.get(code) || code)} <span class="hd-mono">${esc(code)}</span></button>`);
        const recChips = state.recent.filter(r => !state.favorites.has(r.code)).slice(0, 4).map(r => `<button type="button" class="ctl-pin-chip" data-ctl-open="${esc(r.code)}">${icon('history')} ${esc(r.name)} <span class="hd-mono">${esc(r.code)}</span></button>`);
        if (!favChips.length && !recChips.length) {
            box.hidden = true;
            return;
        }
        box.hidden = false;
        box.innerHTML = `${favChips.length ? `<span>Pinned:</span>${favChips.join('')}` : ''}${recChips.length ? `<span>Recent:</span>${recChips.join('')}` : ''}`;
    }

    function renderCtlIndex() {
        const d = state.ctlIndex;
        if (!d) return;
        const regSel = $('ctl-region-filter');
        if (regSel) {
            const regions = [...new Set((d.all_countries || d.countries || []).map(c => c.region).filter(Boolean))].sort();
            const cur = state.dirRegion;
            regSel.innerHTML = '<option value="">All regions</option>' + regions.map(r => `<option value="${esc(r)}">${esc(r)}</option>`).join('');
            regSel.value = regions.includes(cur) ? cur : '';
            state.dirRegion = regSel.value;
        }
        $('ctl-dir-coverage').innerHTML = renderExpandableCoverage(d.coverage, d.caveat, d.generated_at);
        renderQuickPins();
        renderCtlDirectory();
    }

    function renderCtlDirectory() {
        const d = state.ctlIndex;
        if (!d) return;
        const q = ($('ctl-dir-search')?.value || '').trim().toLowerCase();
        const observed = new Map((d.countries || []).map(row => [row.code, row]));
        const catalog = q || state.dirRegion ? (d.all_countries || d.countries || []) : (d.countries || []);
        const rows = catalog.map(row => ({ ...row, ...observed.get(row.code) })).filter(r => {
            if (state.dirRegion && r.region !== state.dirRegion) return false;
            if (!q) return true;
            return r.name.toLowerCase().includes(q) || r.code.toLowerCase() === q || (r.region || '').toLowerCase().includes(q);
        });
        const laneFields = { victimology: 'victimology', targeting: 'actors', origin: 'actors', research: 'research', infrastructure: 'infrastructure' };
        const usable = new Set((d.coverage || []).filter(row => ['available', 'zero_in_window', 'stale'].includes(row.status)).map(row => row.lane));
        const count = (row, field) => row[field + '_count'] || 0;
        const metric = (row, field) => count(row, field) || usable.has(laneFields[field])
            ? number(count(row, field))
            : '<span class="hd-muted" title="Local source data unavailable" aria-label="Local source data unavailable">?</span>';
        rows.sort((a, b) => (state.dirSort === 'name' ? 0 : count(b, state.dirSort) - count(a, state.dirSort)) || a.name.localeCompare(b.name));
        if (!rows.length) {
            $('ctl-dir-list').innerHTML = q || state.dirRegion
                ? stateHtml('search', 'No matching countries', 'Change the search or region filter.')
                : stateHtml('search', 'No local country observations in this period', 'Search for a country or select a wider reporting period.');
            return;
        }
        $('ctl-dir-list').innerHTML = `<div class="ctl-table-scroll" tabindex="0" role="region" aria-label="Scrollable intelligence results"><table class="ctl-table">
            <thead><tr>
                <th style="width:36px;"></th>
                <th>Country</th>
                <th>Region</th>
                <th class="ctl-num">Victimology</th>
                <th class="ctl-num">Targeting</th>
                <th class="ctl-num">Actor Origin</th>
                <th class="ctl-num">Research</th>
                <th class="ctl-num">Infra Geo</th>
            </tr></thead>
            <tbody>${rows.map(r => {
                const fav = state.favorites.has(r.code);
                return `<tr class="ctl-click-row" data-ctl-open="${esc(r.code)}">
                    <td><button type="button" class="ctl-fav-btn ${fav ? 'is-fav' : ''}" data-ctl-fav="${esc(r.code)}" aria-label="${fav ? 'Unpin' : 'Pin'} ${esc(r.name)}" title="${fav ? 'Unpin country' : 'Pin country'}">${icon(fav ? 'star' : 'star_border')}</button></td>
                    <td><button type="button" class="ctl-country-cell ctl-dossier-link" data-ctl-open="${esc(r.code)}">${flagEmblem(r.code)}<strong>${esc(r.name)}</strong><span class="hd-mono hd-muted">${esc(r.code)}</span></button></td>
                    <td class="hd-muted">${esc(r.region || '?')}</td>
                    ${Object.keys(laneFields).map(field => `<td class="ctl-num">${metric(r, field)}</td>`).join('')}
                </tr>`;
            }).join('')}</tbody>
        </table></div>`;
    }

    // ---- Country Intelligence Dossier ----
    function openCountry(code) {
        state.selectedCode = String(code || '').toUpperCase();
        state.activeLane = 'overview';
        state.ctlPage = 1;
        state.ctlQuery = '';
        state.ctlSource = '';
        state.ctlRole = '';
        state.ctlIndustry = '';
        state.expandedIds.clear();
        document.querySelectorAll('[data-ir-view]').forEach(b => {
            const on = b.dataset.irView === 'country';
            b.classList.toggle('active', on);
            b.setAttribute('aria-selected', String(on));
        });
        $('ir-index').hidden = true;
        $('ir-detail').hidden = true;
        $('ctl-index-pane').hidden = true;
        $('ctl-detail-pane').hidden = false;
        loadCountryDetail();
    }

    async function loadCountryDetail() {
        if (!state.selectedCode) return;
        const request = ++state.request;
        fail();
        const box = $('ctl-detail-pane');
        if (!state.ctlDetail || state.ctlDetail.country_code !== state.selectedCode) {
            box.innerHTML = stateHtml('loading', `Loading Country Threat Landscape for ${state.selectedCode}`);
        }
        try {
            const data = await post(`/api/intel-reports/landscape/${encodeURIComponent(state.selectedCode)}`, {
                days: state.days,
                sources: state.ctlSource ? [state.ctlSource] : [],
                roles: state.ctlRole ? [state.ctlRole] : [],
                industry: state.ctlIndustry,
                query: state.ctlQuery,
                include_cases: state.includeCases,
                page: state.ctlPage,
                page_size: state.ctlPageSize,
            });
            if (request !== state.request) return;
            state.ctlDetail = data;
            recordRecent(data.country_code, data.country_name);
            renderCountryDetail();
        } catch (err) {
            if (request === state.request) {
                box.innerHTML = `<button type="button" class="sigma-btn-secondary hd-small" data-ctl-back="1">${icon('arrow_back')} All Countries</button>${stateHtml('error', 'Country Threat Landscape could not be loaded', err.message)}`;
            }
        }
    }

    function renderBarPanel(title, subtitle, items, emptyNote) {
        if (!items || !items.length) {
            return `<section class="ctl-panel-card"><h4><span>${esc(title)}</span>${subtitle ? `<span class="ctl-panel-sub">${esc(subtitle)}</span>` : ''}</h4><p class="hd-muted" style="font-size:.77rem;margin:0;">${esc(emptyNote || 'No supporting records in this window.')}</p></section>`;
        }
        const max = Math.max(1, ...items.map(i => Number(i.count || 0)));
        return `<section class="ctl-panel-card"><h4><span>${esc(title)}</span>${subtitle ? `<span class="ctl-panel-sub">${esc(subtitle)}</span>` : ''}</h4>${items.map(i => `
            <div class="ir-share-row">
                <span>${esc(i.name || i.period)}</span>
                <div class="ir-bar"><i style="width:${Math.max(2, (Number(i.count || 0) / max) * 100)}%"></i><span>${number(i.count)}</span></div>
            </div>`).join('')}</section>`;
    }

    function renderRecordCard(r) {
        const expanded = state.expandedIds.has(r.id);
        const roleCls = r.geo_role === 'actor_origin' ? 'role-origin' : (r.geo_role === 'infrastructure_location' ? 'role-infra' : (r.geo_role === 'country_mention' ? 'role-mention' : 'role-target'));
        const safeHref = safeUrl(r.url);
        const pivot = r.pivot || {};
        const firstInd = (r.indicators && r.indicators[0]) || '';
        const withheldAttr = r.ai_withheld ? ' data-ai-withheld="1"' : '';
        return `<article class="ctl-rec"${withheldAttr} data-ctl-record-id="${esc(r.id)}">
            <div class="ctl-rec-head">
                <div class="ctl-rec-title">${safeHref ? `<a href="${esc(safeHref)}" target="_blank" rel="noopener noreferrer">${esc(r.title)} ${icon('open_in_new')}</a>` : esc(r.title)}</div>
                <div class="ctl-rec-badges">
                    <span class="ctl-tag ${roleCls}">${esc(r.geo_role_label)}</span>
                    <span class="ctl-tag">${esc(r.source)}</span>
                    ${r.restricted ? '<span class="ctl-restricted" title="Sharing restrictions apply">Restricted</span>' : ''}
                </div>
            </div>
            ${r.summary ? `<p class="hd-muted" style="margin:5px 0 0;font-size:.78rem;line-height:1.4;">${esc(r.summary)}</p>` : ''}
            <div class="ctl-rec-meta">
                ${r.organization ? `<span>Org: <strong>${esc(r.organization)}</strong></span>` : ''}
                ${r.actor ? `<span>Actor: <strong>${esc(r.actor)}</strong></span>` : ''}
                ${r.malware ? `<span>Malware/Tool: <strong>${esc(r.malware)}</strong></span>` : ''}
                ${r.industry && r.industry !== 'Unspecified' ? `<span>Industry: ${esc(r.industry)}</span>` : ''}
                ${r.timestamp ? `<span>Observed/Published: <time class="hd-mono">${esc(formatDate(r.timestamp) || r.timestamp)}</time></span>` : '<span>Timestamp: Undated</span>'}
                <span>Confidence: ${esc(labelValue(r.verification))}</span>
            </div>
            <button type="button" class="ctl-dossier-link ctl-record-toggle" data-ctl-expand="${esc(r.id)}" aria-expanded="${expanded}">${icon('info')} ${expanded ? 'Hide provenance and actions' : 'Provenance and actions'}</button>
            ${expanded ? `${firstInd ? `<code class="ctl-indicator-value hd-mono">${esc(defang(firstInd))}</code>` : ''}
            <div class="ctl-rec-actions">
                ${pivot.tab ? `<button type="button" class="sigma-btn-secondary hd-small" data-ctl-pivot="${esc(pivot.tab)}" data-ctl-query="${esc(pivot.query || r.title)}" data-ctl-indicator="${esc(pivot.indicator || '')}">${icon('launch')} Open in module</button>` : ''}
                ${firstInd ? `<button type="button" class="sigma-btn-secondary hd-small" data-ctl-pivot="ioc-search" data-ctl-indicator="${esc(firstInd)}">${icon('travel_explore')} Prefill IOC</button>` : ''}
                ${!r.restricted ? `<button type="button" class="sigma-btn-secondary hd-small" data-ctl-case="${esc(r.id)}">${icon('add_circle')} Add to Case</button>` : ''}
            </div>
            <div class="ctl-rec-prov">
                <div><strong>Provenance:</strong> ${esc(r.provenance_note || 'Local MANTIS record.')}</div>
                <div><strong>Record ID:</strong> <span class="hd-mono">${esc(r.id)}</span> · <strong>Sources (${(r.sources || []).length}):</strong> ${esc((r.sources || []).join(', '))}</div>
                ${r.raw_industry ? `<div><strong>Original sector label:</strong> ${esc(r.raw_industry)}</div>` : ''}
                ${(r.source_references || []).length > 1 ? `<div><strong>Merged references:</strong> ${(r.source_references || []).map(sr => esc(`${sr.source} (${sr.record_id})`)).join(' · ')}</div>` : ''}
            </div>` : ''}
        </article>`;
    }

    function renderPagerControls(laneData) {
        if (!laneData || laneData.total_pages <= 1) return '';
        return `<div class="sigma-pagination-bar tgm-pager" style="display:flex;margin-top:10px;">
            <span class="sigma-pagination-info">Page ${laneData.page} of ${laneData.total_pages} (${number(laneData.total)} records)</span>
            <div class="sigma-pagination-controls">
                <button type="button" class="sigma-btn-secondary hd-small" data-ctl-page="${laneData.page - 1}" ${laneData.page <= 1 ? 'disabled' : ''}>Prev</button>
                <button type="button" class="sigma-btn-secondary hd-small" data-ctl-page="${laneData.page + 1}" ${laneData.page >= laneData.total_pages ? 'disabled' : ''}>Next</button>
            </div>
        </div>`;
    }

    function renderCountryDetail() {
        const d = state.ctlDetail;
        if (!d) return;
        const ov = d.overview || {};
        const lanes = d.lanes || {};
        const sums = d.summaries || {};
        const vic = lanes.victimology || { items: [], total: 0 };
        const actT = lanes.actors_targeting || { items: [], total: 0 };
        const actO = lanes.actors_origin || { items: [], total: 0 };
        const res = lanes.research_malware || { items: [], total: 0 };
        const inf = lanes.infrastructure || { items: [], total: 0, caveat: '' };
        const fav = state.favorites.has(d.country_code);
        const laneCount = (value, lane) => {
            const available = (d.coverage || []).some(source => source.lane === lane && ['available', 'stale', 'zero_in_window'].includes(source.status));
            if (value != null && (Number(value) > 0 || available)) return number(value);
            return '<span title="Local source data unavailable" aria-label="Local source data unavailable">?</span>';
        };

        let laneBody = '';
        if (state.activeLane === 'overview') {
            const recentHighlights = [...new Map([...vic.items, ...actT.items, ...res.items].map(row => [row.id, row])).values()]
                .sort((a, b) => (Date.parse(b.timestamp) || 0) - (Date.parse(a.timestamp) || 0)).slice(0, 6);
            const indLabel = sums.industries_label || 'Referenced Industries (Reporting Context)';
            const hasVicTimeline = (sums.victimology_timeline || []).length > 0;
            const timelineTitle = hasVicTimeline ? 'Victimology Incident Timeline' : 'Article Publication Timeline';
            const timelineSub = hasVicTimeline ? 'Incident observations' : 'Published reporting (not incident counts)';
            const timelineData = hasVicTimeline ? sums.victimology_timeline : (sums.research_timeline || sums.activity_timeline);
            laneBody = `
                <div class="ctl-overview-grid">
                    <section class="ctl-recent">
                        <h3>Recent intelligence</h3>
                        ${recentHighlights.length ? `<div class="ctl-record-list">${recentHighlights.map(renderRecordCard).join('')}</div>` : stateHtml('search', 'No local observations in this period', 'Inspect source coverage or choose a wider reporting period.')}
                    </section>
                    <aside class="ctl-context" aria-label="Reporting context">
                        ${renderBarPanel(indLabel, (sums.victim_industries || []).length ? 'From victimology records' : 'Referenced in reporting', (sums.victim_industries || []).length ? sums.victim_industries : sums.industries, 'No classified industries in this window.')}
                        <section class="ctl-panel-card"><h4>Referenced threat actors</h4>${sums.top_actors?.length ? `<ul class="ctl-actor-list">${sums.top_actors.slice(0, 6).map(row => `<li>${esc(row.name)} <span class="hd-mono">${number(row.count)}</span></li>`).join('')}</ul>` : '<p class="hd-muted">No named actors in this window.</p>'}</section>
                        <section class="ctl-panel-card"><h4>${timelineTitle}</h4><p class="hd-muted">${timelineSub}</p>${timelineData?.length ? `<ol class="ctl-actor-list">${timelineData.slice(-6).map(row => `<li><time>${esc(row.period || row.name)}</time> <span class="hd-mono">${number(row.count)}</span></li>`).join('')}</ol>` : '<p class="hd-muted">No dated records.</p>'}</section>
                    </aside>
                </div>
            `;
        } else if (state.activeLane === 'victimology') {
            laneBody = vic.items.length
                ? `<div class="ctl-record-list">${vic.items.map(renderRecordCard).join('')}</div>${renderPagerControls(vic)}`
                : stateHtml('search', 'No victimology or incident records in this window', 'Zero observed records with incomplete source coverage does not imply zero incidents. Inspect Intelligence Coverage above.');
        } else if (state.activeLane === 'actors') {
            const targetHtml = actT.items.length
                ? `<div class="ctl-record-list">${actT.items.map(renderRecordCard).join('')}</div>${renderPagerControls(actT)}`
                : `<p class="hd-muted" style="font-size:.79rem;">No documented campaign targeting records matched the current filters.</p>`;
            const originHtml = actO.items.length
                ? `<div class="ctl-record-list">${actO.items.map(renderRecordCard).join('')}</div>${renderPagerControls(actO)}`
                : `<p class="hd-muted" style="font-size:.79rem;">No reported actor origins matched the current filters.</p>`;
            laneBody = `
                <h4 class="ctl-subsection-title">${icon('groups')} Reported Campaign Targeting (${number(actT.total)} records · ${number(ov.targeting_actors)} named actors)</h4>
                ${targetHtml}
                <h4 class="ctl-subsection-title" style="margin-top:16px;">${icon('public')} Reported Actor Origin — Separate Relationship (${number(actO.total)} records · ${number(ov.origin_actors)} named actors)</h4>
                <p class="hd-muted" style="font-size:.75rem;margin-top:-4px;">Reported actor origin does not establish current targeting of ${esc(d.country_name)}.</p>
                ${originHtml}
            `;
        } else if (state.activeLane === 'research') {
            const directResearch = res.items.filter(r => r.geo_role !== 'country_mention');
            const mentionsOnly = res.items.filter(r => r.geo_role === 'country_mention');
            if (!res.items.length) {
                laneBody = stateHtml('search', 'No CTI articles, social mentions, or linked malware records matched', 'Check CTI Articles or Threat Actors KB coverage above.');
            } else {
                laneBody = `
                    ${directResearch.length ? `<h4 class="ctl-subsection-title">${icon('article')} Malware &amp; Direct Research (${directResearch.length})</h4><div class="ctl-record-list">${directResearch.map(renderRecordCard).join('')}</div>` : ''}
                    ${mentionsOnly.length ? `<h4 class="ctl-subsection-title" style="margin-top:${directResearch.length ? '16px' : '0'};">${icon('info')} General Country Mentions in Reporting (${mentionsOnly.length})</h4><p class="hd-muted" style="font-size:.75rem;margin-top:-4px;">A country mentioned in an article does not establish targeting or a cyber incident.</p><div class="ctl-record-list">${mentionsOnly.map(renderRecordCard).join('')}</div>` : ''}
                    ${renderPagerControls(res)}
                `;
            }
        } else if (state.activeLane === 'infrastructure') {
            laneBody = `
                <div class="ctl-caveat is-infra" style="margin-bottom:10px;">${icon('warning')} <span>${esc(inf.caveat || 'Infrastructure geolocation reflects IP/network location only and does not establish victimhood, attacker origin, or confirmed compromise.')}</span></div>
                ${inf.items.length
                    ? `<div class="ctl-record-list">${inf.items.map(renderRecordCard).join('')}</div>${renderPagerControls(inf)}`
                    : stateHtml('search', 'No local infrastructure geography observations matched', 'NetAPI Nightwatch, AOF Intelligence, or Exposed AI Agents snapshots populate this lane when synced.')}
            `;
        }

        const sourceOptions = (d.coverage || []).map(c => `<option value="${esc(c.source_id)}" ${state.ctlSource === c.source_id ? 'selected' : ''}>${esc(c.label)}</option>`).join('');
        const roleOptions = ((d.filters_meta || {}).roles || []).map(r => `<option value="${esc(r.id)}" ${state.ctlRole === r.id ? 'selected' : ''}>${esc(r.label)}</option>`).join('');
        const indOptions = ((d.filters_meta || {}).industries || []).map(ind => `<option value="${esc(ind)}" ${state.ctlIndustry === ind ? 'selected' : ''}>${esc(ind)}</option>`).join('');

        const box = $('ctl-detail-pane');
        box.innerHTML = `
            <div class="ctl-dossier-header">
                <div class="ctl-dossier-id">
                    <button type="button" class="sigma-btn-secondary hd-small" data-ctl-back="1">${icon('arrow_back')} Countries</button>
                    ${flagEmblem(d.country_code, true)}
                    <div>
                        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                            <h2>${esc(d.country_name)}</h2>
                            <span class="ctl-iso-badge">${esc(d.country_code)}</span>
                            <button type="button" class="ctl-fav-btn ${fav ? 'is-fav' : ''}" data-ctl-fav="${esc(d.country_code)}" title="${fav ? 'Unpin country' : 'Pin country'}">${icon(fav ? 'star' : 'star_border')}</button>
                        </div>
                        <div class="ctl-dossier-meta">
                            ${d.region ? `<span>${esc(d.region)}</span><span>·</span>` : ''}
                            <span>Aggregated locally ${esc(formatDate(d.generated_at) || d.generated_at)}</span>
                            ${ov.deduplicated_overlaps ? `<span>·</span><span>${plural(ov.deduplicated_overlaps, 'overlapping incident report')} deduplicated</span>` : ''}
                        </div>
                    </div>
                </div>
                <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;">
                    <select id="ctl-detail-period" class="ctl-select" aria-label="Period">
                        <option value="7" ${state.days === 7 ? 'selected' : ''}>Last 7 days</option>
                        <option value="30" ${state.days === 30 ? 'selected' : ''}>Last 30 days</option>
                        <option value="90" ${state.days === 90 ? 'selected' : ''}>Last 90 days</option>
                        <option value="365" ${state.days === 365 ? 'selected' : ''}>Last 12 months</option>
                        <option value="0" ${state.days === 0 ? 'selected' : ''}>All available</option>
                    </select>
                    <button type="button" class="btn-secondary df-tool-btn" data-ctl-refresh="1">${icon('refresh')} Refresh Local</button>
                </div>
            </div>

            ${renderExpandableCoverage(d.coverage, d.caveat, d.generated_at)}

            <div class="ctl-metrics-strip">
                <div class="ctl-metric-card"><span class="ctl-metric-label">Victimology &amp; Incidents</span><strong class="ctl-metric-val">${laneCount(ov.victimology_incidents, 'victimology')}</strong><span class="ctl-metric-sub">${plural(ov.ransomware_claims || 0, 'ransomware claim')} · ${plural(ov.breach_reports || 0, 'breach report')}</span></div>
                <div class="ctl-metric-card"><span class="ctl-metric-label">Campaign Targeting Records</span><strong class="ctl-metric-val">${laneCount(ov.targeting_records ?? actT.total, 'actors')}</strong><span class="ctl-metric-sub">${plural(ov.targeting_actors || 0, 'distinct named actor')}</span></div>
                <div class="ctl-metric-card"><span class="ctl-metric-label">Research &amp; Malware</span><strong class="ctl-metric-val">${laneCount(ov.research_and_malware, 'research')}</strong><span class="ctl-metric-sub">${number(ov.malware_families)} linked malware/tools</span></div>
                <div class="ctl-metric-card"><span class="ctl-metric-label">Infrastructure Geo</span><strong class="ctl-metric-val">${laneCount(ov.infrastructure_observations, 'infrastructure')}</strong><span class="ctl-metric-sub">Active sources: ${number(ov.active_sources)} / ${number(ov.total_sources)}</span></div>
            </div>

            <div class="ctl-shell">
                <div class="ctl-lane-tabs" role="group" aria-label="Dossier sections">
                    <button type="button" class="ctl-lane-tab ${state.activeLane === 'overview' ? 'active' : ''}" data-ctl-lane="overview" aria-pressed="${state.activeLane === 'overview'}">${icon('info')} Overview</button>
                    <button type="button" class="ctl-lane-tab ${state.activeLane === 'victimology' ? 'active' : ''}" data-ctl-lane="victimology" aria-pressed="${state.activeLane === 'victimology'}">${icon('shield')} Victimology &amp; Incidents</button>
                    <button type="button" class="ctl-lane-tab ${state.activeLane === 'actors' ? 'active' : ''}" data-ctl-lane="actors" aria-pressed="${state.activeLane === 'actors'}">${icon('groups')} Threat Actors &amp; Campaigns</button>
                    <button type="button" class="ctl-lane-tab ${state.activeLane === 'research' ? 'active' : ''}" data-ctl-lane="research" aria-pressed="${state.activeLane === 'research'}">${icon('article')} Research &amp; Malware</button>
                    <button type="button" class="ctl-lane-tab ${state.activeLane === 'infrastructure' ? 'active' : ''}" data-ctl-lane="infrastructure" aria-pressed="${state.activeLane === 'infrastructure'}">${icon('dns')} Infrastructure Geography</button>
                </div>

                ${state.activeLane !== 'overview' ? `<div class="ctl-toolbar">
                    <label class="ctl-search">${icon('search')}<input type="search" id="ctl-filter-q" value="${esc(state.ctlQuery)}" placeholder="Filter records by org, actor, malware, title…" aria-label="Filter country records"></label>
                    <select id="ctl-filter-source" class="ctl-select" aria-label="Source filter"><option value="">All sources</option>${sourceOptions}</select>
                    <select id="ctl-filter-role" class="ctl-select" aria-label="Relationship filter"><option value="">All relationships</option>${roleOptions}</select>
                    <select id="ctl-filter-industry" class="ctl-select" aria-label="Industry filter"><option value="">All industries</option>${indOptions}</select>
                    <label class="ctl-opt-toggle"><input type="checkbox" id="ctl-include-cases" ${state.includeCases ? 'checked' : ''}> Authorized cases</label>
                </div>` : ''}

                <div id="ctl-lane-content" class="ctl-tab-panel">${laneBody}</div>
            </div>
        `;

        $('ctl-detail-period')?.addEventListener('change', e => { state.days = Number(e.target.value); state.ctlPage = 1; loadCountryDetail(); });
        let qTimer = null;
        $('ctl-filter-q')?.addEventListener('input', e => { state.ctlQuery = e.target.value; state.ctlPage = 1; clearTimeout(qTimer); qTimer = setTimeout(loadCountryDetail, 220); });
        $('ctl-filter-source')?.addEventListener('change', e => { state.ctlSource = e.target.value; state.ctlPage = 1; loadCountryDetail(); });
        $('ctl-filter-role')?.addEventListener('change', e => { state.ctlRole = e.target.value; state.ctlPage = 1; loadCountryDetail(); });
        $('ctl-filter-industry')?.addEventListener('change', e => { state.ctlIndustry = e.target.value; state.ctlPage = 1; loadCountryDetail(); });
        $('ctl-include-cases')?.addEventListener('change', e => { state.includeCases = e.target.checked; state.ctlPage = 1; loadCountryDetail(); });
    }

    function findRecordById(rid) {
        const lanes = (state.ctlDetail || {}).lanes || {};
        for (const key of ['victimology', 'actors_targeting', 'actors_origin', 'research_malware', 'infrastructure']) {
            const found = (lanes[key]?.items || []).find(r => r.id === rid);
            if (found) return found;
        }
        return null;
    }

    function runPivot(tab, query, indicator) {
        if (tab === 'ioc-search' && indicator) {
            document.querySelector('.nav-item[data-tab="ioc-search"]')?.click();
            setTimeout(() => {
                const inp = document.getElementById('ioc-input') || document.getElementById('search-input');
                if (inp) { inp.value = indicator; inp.focus(); }
            }, 120);
            return;
        }
        const nav = document.querySelector(`.nav-item[data-tab="${CSS.escape(tab)}"]`);
        if (nav) nav.click();
        if (query) {
            setTimeout(() => {
                const searchMap = { ta: '#ta-search', mwtools: '#mw-search', cti: '#cti-search', 'ransom-victims': '#rv-search', 'breach-watcher': '#bw-search' };
                const el = searchMap[tab] ? document.querySelector(searchMap[tab]) : null;
                if (el) { el.value = query; el.dispatchEvent(new Event('input', { bubbles: true })); }
            }, 180);
        }
    }

    function promoteRecordToCase(rid) {
        const r = findRecordById(rid);
        if (!r || r.restricted) return;
        const T = window.CaseTools;
        if (!T || typeof T.addToCase !== 'function' || typeof T.evidenceItem !== 'function') {
            window.showToast?.('Case Manager integration is unavailable.', true);
            return;
        }
        T.addToCase({
            title: `Add ${r.country_name} intelligence to case`,
            open: 'evidence',
            items: [T.evidenceItem({
                kind: 'observation',
                title: `[${r.country_code}] ${r.title}`,
                source: `Country Threat Landscape (${r.source})`,
                record_id: r.id,
                url: r.url || '',
                published_at: r.timestamp || '',
                collected_at: (state.ctlDetail && state.ctlDetail.generated_at) || new Date().toISOString(),
                snapshot: {
                    evidence_type: 'country_landscape_observation',
                    country_code: r.country_code, country_name: r.country_name,
                    geo_role: r.geo_role, geo_role_label: r.geo_role_label,
                    source: r.source, sources: r.sources,
                    organization: r.organization, actor: r.actor, malware: r.malware,
                    industry: r.industry, verification: r.verification,
                    provenance_note: r.provenance_note, summary: r.summary,
                },
            })],
        });
    }

    // ---- Industries Directory & Dossier ----
    async function loadIndustries() {
        const request = ++state.request;
        fail();
        $('ir-list').innerHTML = stateHtml('loading', 'Loading industry reports');
        try {
            const data = await post('/api/intel-reports/industries', { days: state.days || 30 });
            if (request !== state.request) return;
            state.indData = data;
            renderIndustryIndex();
        } catch (error) {
            if (request === state.request) $('ir-list').innerHTML = stateHtml('error', 'Industry reports could not be loaded', error.message);
        }
    }

    function renderIndustryIndex() {
        const d = state.indData;
        if (!d) return;
        const rows = d.industries || [];
        $('ir-articles').textContent = number(d.articles_in_window);
        $('ir-tagged').textContent = number(d.articles_tagged);
        $('ir-pending').textContent = number(d.pending);
        $('ir-found').textContent = number(rows.length);
        $('ir-tag').hidden = !d.pending;
        $('ir-tag').disabled = state.tagging;
        $('ir-tag').querySelector('span:last-child').textContent = `Classify ${plural(d.pending, 'article')}`;
        $('ir-note').textContent = `Counts reflect published CTI articles referencing each industry — not attack frequency or confirmed incident counts.${d.excluded ? ` ${plural(d.excluded, 'article')} on unrelated topics or duplicate syndication excluded.` : ''}`;
        renderIndustryList();
        window.MantisAIGate?.apply();
    }

    function renderIndustryList() {
        if (!state.indData) return;
        const q = ($('ir-search').value || '').trim().toLowerCase();
        const rows = state.indData.industries || [];
        const list = rows.filter(r => !q || r.name.toLowerCase().includes(q))
            .sort((a, b) => $('ir-sort').value === 'name' ? a.name.localeCompare(b.name) : b.articles - a.articles || a.name.localeCompare(b.name));
        if (!list.length) {
            $('ir-list').innerHTML = rows.length
                ? stateHtml('search', 'No matching industries', 'Adjust the search term.')
                : stateHtml('search', 'No classified industry articles yet', 'Use the explicit Classify action to tag collected CTI articles.');
            return;
        }
        if (state.indLayout === 'table') {
            $('ir-list').innerHTML = `<div class="ctl-table-scroll" tabindex="0" role="region" aria-label="Scrollable intelligence results"><table class="ctl-table">
                <thead><tr><th>Industry</th><th class="ctl-num">Related Articles</th></tr></thead>
                <tbody>${list.map(r => `<tr class="ctl-click-row" data-ir-open="${esc(r.name)}">
                    <td><button type="button" class="ctl-ind-icon-name ctl-dossier-link" data-ir-open="${esc(r.name)}">${icon(industryIcon(r.name))}${esc(r.name)}</button></td>
                    <td class="ctl-num">${number(r.articles)}</td>
                </tr>`).join('')}</tbody>
            </table></div>`;
        } else {
            $('ir-list').innerHTML = `<div class="ctl-ind-grid">${list.map(r => `<button type="button" class="ctl-ind-card" data-ir-open="${esc(r.name)}">
                <div class="ctl-ind-card-head">
                    <span class="ctl-ind-icon-name">${icon(industryIcon(r.name))}${esc(r.name)}</span>
                </div>
                <span class="hd-muted" style="font-size:.72rem;">${plural(r.articles, 'article')} in reporting window</span>
            </button>`).join('')}</div>`;
        }
    }

    async function classify() {
        if (state.tagging || !state.indData) return;
        const total = state.indData.pending;
        if (!total) return;
        if (!await window.mantisConfirm({ title: 'Classify articles', message: `Send ${plural(total, 'article')} to your AI provider in about ${plural(Math.ceil(total / 6), 'request')}?`, confirmText: 'Classify' })) return;
        state.tagging = true;
        $('ir-tag').disabled = true;
        $('ir-progress').hidden = false;
        fail();
        let problem = '', done = 0;
        try {
            for (let i = 0; i < 400; i++) {
                showProgress($('ir-progress'), { percent: done / total * 100, label: 'Classifying articles', meta: `${number(done)} of ${number(total)}` });
                const r = await post('/api/intel-reports/tag', { days: state.days || 30, reclassify: false });
                done += r.tagged || 0;
                if (!r.ok) { problem = r.error || 'The classification stopped.'; break; }
                if (!r.tagged || !r.remaining) break;
            }
        } catch (error) { problem = error.message; }
        state.tagging = false;
        $('ir-progress').hidden = true;
        if (!state.indDetail) await loadIndustries();
        if (problem) { fail(problem); window.MantisAIGate?.refresh(); }
    }

    async function openIndustryDetail(value) {
        fail();
        const box = $('ir-detail'), request = ++state.request;
        $('ir-index').hidden = true;
        box.hidden = false;
        state.indTab = 'overview';
        state.indArtQuery = '';
        state.indArtSource = '';
        state.indArtSort = 'newest';
        state.indArtPage = 1;
        state.indBriefState = 'ready';
        state.indBriefHtml = '';
        box.innerHTML = stateHtml('loading', 'Loading industry dossier');
        try {
            const d = await post(`/api/intel-reports/industry?name=${encodeURIComponent(value)}`, { days: state.days || 30 });
            if (request !== state.request) return;
            state.indDetail = d;
            renderIndustryDetailShell();
            renderIndustryDetailBody();
            window.MantisAIGate?.apply();
        } catch (error) {
            if (request === state.request) box.innerHTML = `<button type="button" class="sigma-btn-secondary hd-small" data-ir-back="1">${icon('arrow_back')} All industries</button>${stateHtml('error', 'The report could not be loaded', error.message)}`;
        }
    }

    function renderIndustryDetailShell() {
        const d = state.indDetail;
        if (!d) return;
        const periodLbl = (state.days || 30) === 365 ? 'Last 12 months' : `Last ${state.days || 30} days`;
        $('ir-detail').innerHTML = `
            <div class="ctl-dossier-header">
                <div class="ctl-dossier-id">
                    <button type="button" class="sigma-btn-secondary hd-small" data-ir-back="1">${icon('arrow_back')} Industries</button>
                    <span class="ctl-flag-emblem lg">${icon(industryIcon(d.name))}</span>
                    <div>
                        <h2>${esc(d.name)}</h2>
                        <div class="ctl-dossier-meta"><span>Industry Intelligence Dossier</span><span>·</span><span>${esc(periodLbl)}</span><span>·</span><span>Article volume ≠ attack count</span></div>
                    </div>
                </div>
            </div>
            <div class="ctl-metrics-strip cols-3">
                <div class="ctl-metric-card"><span class="ctl-metric-label">Related Articles</span><strong class="ctl-metric-val">${number((d.articles || []).length)}</strong><span class="ctl-metric-sub">Classified local CTI articles</span></div>
                <div class="ctl-metric-card"><span class="ctl-metric-label">Publishers</span><strong class="ctl-metric-val">${number(d.sources)}</strong><span class="ctl-metric-sub">Distinct reporting sources</span></div>
                <div class="ctl-metric-card"><span class="ctl-metric-label">Latest Article</span><strong class="ctl-metric-val" style="font-size:1.05rem;">${esc(formatDate(d.latest) || '—')}</strong><span class="ctl-metric-sub">Most recent publication date</span></div>
            </div>
            <div class="ctl-shell">
                <div class="ctl-lane-tabs" role="group" aria-label="Dossier sections">
                    <button type="button" class="ctl-lane-tab" data-ir-dtab="overview">${icon('info')} Overview</button>
                    <button type="button" class="ctl-lane-tab" data-ir-dtab="research">${icon('article')} Threat Research <span class="ctl-lane-count">${number((d.articles || []).length)}</span></button>
                    <button type="button" class="ctl-lane-tab" data-ir-dtab="countries">${icon('public')} Countries <span class="ctl-lane-count">${number((d.countries || []).length)}</span></button>
                    <button type="button" class="ctl-lane-tab" data-ir-dtab="related">${icon('domain')} Related Industries <span class="ctl-lane-count">${number((d.industries || []).length)}</span></button>
                </div>
                <div id="ir-detail-body" class="ctl-tab-panel"></div>
            </div>
        `;
    }

    function renderIndustryDetailBody() {
        const d = state.indDetail;
        const body = $('ir-detail-body');
        if (!d || !body) return;
        document.querySelectorAll('[data-ir-dtab]').forEach(b => {
            const selected = b.dataset.irDtab === state.indTab;
            b.classList.toggle('active', selected);
            b.setAttribute('aria-pressed', String(selected));
        });

        if (state.indTab === 'overview') {
            const recent = (d.articles || []).slice(0, 5);
            body.innerHTML = `
                <div class="ctl-overview-grid">
                    <section class="ctl-panel-card full">
                        <h4><span>Intelligence Brief</span><button type="button" class="sigma-btn-secondary hd-small" data-ir-brief="1" ${state.indBriefState === 'generating' ? 'disabled' : ''}>${icon('auto_awesome')} ${state.indBriefState === 'generating' ? 'Generating…' : 'Write brief with AI'}</button></h4>
                        <div id="ir-brief-body">${state.indBriefHtml || '<p class="hd-muted" style="margin:0;font-size:.79rem;">Explicit analyst action: generate a citation-grounded brief from eligible local articles in this window. Restricted publisher bodies are excluded.</p>'}</div>
                    </section>
                    ${renderBarPanel('Countries Referenced in Articles', 'Mentioned in reporting (not confirmed targeting)', (d.countries || []).map(c => ({ name: c.name, count: c.articles })), 'No countries referenced in these articles.')}
                    ${renderBarPanel('Co-Occurring Industries', 'Other industries in the same articles', (d.industries || []).map(i => ({ name: i.name, count: i.articles })), 'No co-occurring industries recorded.')}
                    <section class="ctl-panel-card full">
                        <h4><span>Recent Relevant Research</span><span class="ctl-panel-sub">Top ${recent.length} of ${(d.articles || []).length} articles</span></h4>
                        ${recent.length ? `<div class="ctl-record-list">${recent.map(a => `<article class="ctl-rec">
                            <div class="ctl-rec-head"><div class="ctl-rec-title">${safeUrl(a.url) ? `<a href="${esc(safeUrl(a.url))}" target="_blank" rel="noopener noreferrer">${esc(a.title)} ${icon('open_in_new')}</a>` : esc(a.title)}</div><span class="ctl-tag">${esc(a.source)}</span></div>
                            ${a.excerpt ? `<p class="hd-muted" style="margin:5px 0 0;font-size:.77rem;" data-ai-source="cti_articles">${esc(a.excerpt)}</p>` : ''}
                            <div class="ctl-rec-meta"><span>Published: ${esc(formatDate(a.date) || '—')}</span></div>
                        </article>`).join('')}</div>` : '<p class="hd-muted" style="margin:0;">No articles in this reporting window.</p>'}
                    </section>
                </div>
            `;
            window.MantisAIGate?.apply();
        } else if (state.indTab === 'research') {
            const allArts = d.articles || [];
            const pubs = [...new Set(allArts.map(a => a.source).filter(Boolean))].sort();
            const q = state.indArtQuery.trim().toLowerCase();
            let filtered = allArts.filter(a => {
                if (state.indArtSource && a.source !== state.indArtSource) return false;
                if (!q) return true;
                return (a.title || '').toLowerCase().includes(q) || (a.excerpt || '').toLowerCase().includes(q) || (a.source || '').toLowerCase().includes(q);
            });
            filtered = [...filtered].sort((a, b) => state.indArtSort === 'oldest' ? String(a.date || '').localeCompare(String(b.date || '')) : String(b.date || '').localeCompare(String(a.date || '')));
            const pageSize = 15;
            const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
            if (state.indArtPage > totalPages) state.indArtPage = totalPages;
            const pageRows = filtered.slice((state.indArtPage - 1) * pageSize, state.indArtPage * pageSize);
            body.innerHTML = `
                <div class="ctl-toolbar" style="padding:0 0 12px;border-bottom:1px solid var(--ctl-border);margin-bottom:12px;">
                    <label class="ctl-search">${icon('search')}<input type="search" id="ir-art-search" value="${esc(state.indArtQuery)}" placeholder="Search articles, summaries, or publishers…" aria-label="Search industry articles"></label>
                    <select id="ir-art-pub" class="ctl-select" aria-label="Filter by publisher"><option value="">All publishers (${pubs.length})</option>${pubs.map(p => `<option value="${esc(p)}" ${state.indArtSource === p ? 'selected' : ''}>${esc(p)}</option>`).join('')}</select>
                    <select id="ir-art-sort" class="ctl-select" aria-label="Sort articles"><option value="newest" ${state.indArtSort === 'newest' ? 'selected' : ''}>Newest first</option><option value="oldest" ${state.indArtSort === 'oldest' ? 'selected' : ''}>Oldest first</option></select>
                </div>
                ${pageRows.length ? `<div class="ctl-record-list">${pageRows.map(a => `<article class="ctl-rec">
                    <div class="ctl-rec-head"><div class="ctl-rec-title">${safeUrl(a.url) ? `<a href="${esc(safeUrl(a.url))}" target="_blank" rel="noopener noreferrer">${esc(a.title)} ${icon('open_in_new')}</a>` : esc(a.title)}</div><span class="ctl-tag">${esc(a.source)}</span></div>
                    ${a.excerpt ? `<p class="hd-muted" style="margin:5px 0 0;font-size:.77rem;" data-ai-source="cti_articles">${esc(a.excerpt)}</p>` : ''}
                    <div class="ctl-rec-meta"><span>Published: ${esc(formatDate(a.date) || '—')}</span></div>
                </article>`).join('')}</div>` : stateHtml('search', 'No matching articles', 'Adjust the search or publisher filter.')}
                ${totalPages > 1 ? `<div class="sigma-pagination-bar tgm-pager" style="display:flex;margin-top:10px;"><span class="sigma-pagination-info">Page ${state.indArtPage} of ${totalPages} (${filtered.length} articles)</span><div class="sigma-pagination-controls"><button type="button" class="sigma-btn-secondary hd-small" data-ir-art-page="${state.indArtPage - 1}" ${state.indArtPage <= 1 ? 'disabled' : ''}>Prev</button><button type="button" class="sigma-btn-secondary hd-small" data-ir-art-page="${state.indArtPage + 1}" ${state.indArtPage >= totalPages ? 'disabled' : ''}>Next</button></div></div>` : ''}
            `;
            $('ir-art-search')?.addEventListener('input', e => { state.indArtQuery = e.target.value; state.indArtPage = 1; renderIndustryDetailBody(); });
            $('ir-art-pub')?.addEventListener('change', e => { state.indArtSource = e.target.value; state.indArtPage = 1; renderIndustryDetailBody(); });
            $('ir-art-sort')?.addEventListener('change', e => { state.indArtSort = e.target.value; state.indArtPage = 1; renderIndustryDetailBody(); });
        } else if (state.indTab === 'countries') {
            const countries = d.countries || [];
            const codeByName = new Map(((state.ctlIndex && state.ctlIndex.all_countries) || []).map(c => [c.name.toLowerCase(), c.code]));
            body.innerHTML = `
                <p class="hd-muted" style="margin:0 0 10px;font-size:.76rem;">Countries referenced in articles tagged with ${esc(d.name)}. Mention in an article does not establish targeting or victimhood.</p>
                ${countries.length ? `<div class="hd-table-wrap"><table class="hd-table"><thead><tr><th>Country</th><th class="ctl-num">Articles</th><th style="text-align:right;">Country Dossier</th></tr></thead><tbody>${countries.map(c => {
                    const cc = c.code || codeByName.get(String(c.name || '').toLowerCase()) || '';
                    return `<tr><td><strong>${esc(c.name)}</strong>${cc ? ` <span class="ctl-iso-badge">${esc(cc)}</span>` : ''}</td><td class="ctl-num">${number(c.articles)}</td><td style="text-align:right;">${cc ? `<button type="button" class="sigma-btn-secondary hd-small" data-ctl-open="${esc(cc)}">Open country profile</button>` : '<span class="hd-muted">—</span>'}</td></tr>`;
                }).join('')}</tbody></table></div>` : '<p class="hd-muted">No countries referenced in these articles.</p>'}
            `;
        } else if (state.indTab === 'related') {
            const inds = d.industries || [];
            body.innerHTML = inds.length
                ? `<div class="hd-table-wrap"><table class="hd-table"><thead><tr><th>Related Industry</th><th class="ctl-num">Shared Articles</th><th style="text-align:right;">Dossier</th></tr></thead><tbody>${inds.map(i => `<tr><td><span class="ctl-ind-icon-name">${icon(industryIcon(i.name))}${esc(i.name)}</span></td><td class="ctl-num">${number(i.articles)}</td><td style="text-align:right;"><button type="button" class="sigma-btn-secondary hd-small" data-ir-open="${esc(i.name)}">Open dossier</button></td></tr>`).join('')}</tbody></table></div>`
                : '<p class="hd-muted">No other industries co-occurred in these articles.</p>';
        }
    }

    async function brief() {
        const detail = state.indDetail;
        if (!detail || state.indBriefState === 'generating') return;
        state.indBriefState = 'generating';
        state.indBriefHtml = stateHtml('loading', 'Reading eligible articles');
        renderIndustryDetailBody();
        try {
            const r = await post(`/api/intel-reports/brief?kind=${detail.kind}&value=${encodeURIComponent(detail.value)}`, { days: state.days || 30 });
            if (state.indDetail !== detail) return;
            const order = new Map((r.references || []).map((ref, i) => [ref.n, i + 1]));
            state.indBriefState = 'completed';
            state.indBriefHtml = (r.points || []).length
                ? `<ul class="ca-points">${r.points.map(p => `<li>${esc(p.text)} ${p.sources.map(n => `<button type="button" class="ir-cite" data-ir-cite="${order.get(n)}">${order.get(n)}</button>`).join('')}</li>`).join('')}</ul>
                   <h4 class="mantis-section">Supporting Sources</h4>
                   <ol class="ir-refs">${(r.references || []).map((ref, i) => `<li id="ir-ref-${i + 1}">${safeUrl(ref.url) ? `<a class="tgm-link" href="${esc(safeUrl(ref.url))}" target="_blank" rel="noopener noreferrer">${esc(ref.title)} ${icon('open_in_new')}</a>` : esc(ref.title)} <span class="hd-muted">${esc(ref.source)}, ${esc(formatDate(ref.date))}</span></li>`).join('')}</ol>`
                : '<p class="hd-muted" style="margin:0;">Insufficient eligible evidence in the selected window to generate a brief.</p>';
        } catch (error) {
            state.indBriefState = 'failed';
            state.indBriefHtml = `<div class="hd-alert error">${esc(error.message)}</div>`;
            window.MantisAIGate?.refresh();
        }
        renderIndustryDetailBody();
    }

    window.initIntelReports = () => {
        build();
        $('intel-reports-pane').style.display = 'block';
        show(state.view);
    };
})();

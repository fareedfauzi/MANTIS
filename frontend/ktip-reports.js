/*
 * CTI Articles > Kaspersky TIP Reports: the reports that the analyst's own subscription lists.
 * The list is fetched once for a period and then filtered here. A report file is fetched only after a confirmation.
 * Everything on this page is commercial intelligence: it stays in memory and out of AI requests (data-ai-withheld).
 */
(function () {
    const { escapeHtml: esc, icon, badge, formatDate, openModal, stateHtml } = window.MantisUtils;
    const $ = id => document.getElementById(id);
    const GROUPS = { apt: 'APT', fin: 'Crimeware', ics: 'Industrial' };
    const TYPES = { notes: 'Researcher notes', monthly: 'Monthly report', vuln: 'Vulnerability analysis', alert: 'Security alert', statistics: 'Threat statistics' };
    const FILES = [['summary', 'Executive Summary', 'PDF'], ['pdf', 'Full Report', 'PDF'], ['iocs', 'Indicators', 'OpenIOC'], ['yara', 'YARA Rules', 'Text'], ['suricata', 'Suricata Rules', 'Text']];
    const PAGE = 25, DAY = 86400000;
    const plural = (n, word) => `${Number(n).toLocaleString()} ${word}${n === 1 ? '' : 's'}`;
    const label = (names, code) => (Object.hasOwn(names, code) ? names[code] : code);
    const isoDay = time => new Date(time).toISOString().slice(0, 10);
    // Kaspersky counts days in UTC.
    const dayText = value => (value ? formatDate(String(value).slice(0, 10)) : '');

    const fresh = () => ({ token: '', period: '', data: null, error: null, loading: false, page: 1, request: 0, search: null });
    let state = fresh();

    function period() {
        const today = isoDay(Date.now()), range = $('kr-range').value;
        if (range === 'custom') return { start: $('kr-start').value, end: $('kr-end').value || today };
        return { start: isoDay(Date.now() - Number(range) * DAY), end: today };
    }

    // ---- Requests ----
    async function load(refresh = false) {
        const { start, end } = period();
        if (!start || end < start) { $('kr-note').textContent = 'Choose a first day that is before the last day.'; return; }
        const request = ++state.request;
        Object.assign(state, { period: `${start}/${end}`, loading: true, error: null, search: null, page: 1 });
        render();
        try {
            const data = await window.ktipFetch(`/api/ktip/reports?${new URLSearchParams({ start, end, refresh })}`);
            if (request !== state.request) return;
            state.data = data;
            typeOptions();
        } catch (error) {
            if (request !== state.request) return;
            state.data = null;
            state.error = error;
        }
        state.loading = false;
        render();
    }

    async function searchText(query, more = false) {
        const request = ++state.request, before = more ? state.search.items : [];
        state.search = { query, items: before, total: more ? state.search.total : 0, loading: true, error: null };
        state.page = more ? state.page : 1;
        render();
        try {
            const data = await window.ktipFetch(`/api/ktip/reports/search?${new URLSearchParams({ q: query, skip: before.length })}`);
            if (request !== state.request) return;
            const found = (Array.isArray(data.items) ? data.items : []).filter(r => r && typeof r === 'object').map(fromSearch);
            state.search = { query, items: [...before, ...found], total: Number(data.total_count) || 0, done: !found.length, loading: false, error: null };
        } catch (error) {
            if (request !== state.request) return;
            state.search = { ...state.search, loading: false, error };
        }
        render();
    }
    /** A search result names fewer fields than the list. A report that the list holds is shown with all of them. */
    function fromSearch(row) {
        const known = state.data?.items.find(r => r.id === row.id);
        if (known) return known;
        const at = new Date(typeof row.published === 'number' ? row.published * 1000 : row.published || '');
        return { id: String(row.id || ''), title: String(row.title || row.id || 'Untitled report'), description: String(row.description || ''), group: String(row.report_group || '').toLowerCase(), type: '', published: Number.isNaN(at.valueOf()) ? '' : at.toISOString(), partial: true };
    }

    // ---- List ----
    const tagsOf = r => [...(r.actors || []), ...(r.software || []), ...(r.cves || []), ...(r.industries || []), ...(r.regions || []), ...(r.tags || [])];
    function matching() {
        const group = $('kr-group').value, type = $('kr-type').value;
        const words = state.search ? [] : $('kr-search').value.trim().toLowerCase().split(/\s+/).filter(Boolean);
        return (state.search ? state.search.items : state.data?.items || []).filter(r => {
            if (group && r.group !== group || type && r.type !== type) return false;
            const text = words.length ? [r.id, r.title, r.description, ...tagsOf(r)].join('\n').toLowerCase() : '';
            return words.every(word => text.includes(word));
        });
    }
    function typeOptions() {
        const select = $('kr-type'), chosen = select.value;
        const types = [...new Set(state.data.items.map(r => r.type).filter(Boolean))].sort((a, b) => label(TYPES, a).localeCompare(label(TYPES, b)));
        select.innerHTML = '<option value="">All report types</option>' + types.map(t => `<option value="${esc(t)}">${esc(label(TYPES, t))}</option>`).join('');
        select.value = types.includes(chosen) ? chosen : '';
    }
    const row = r => {
        const tags = [...new Set(tagsOf(r))], shown = tags.slice(0, 5);
        return `<article class="ca-row ca-row-text" data-kr-report="${esc(r.id)}"><div class="ca-main">
            <h3><button type="button">${esc(r.title)}</button></h3>${r.description ? `<p>${esc(r.description)}</p>` : ''}
            <div class="ca-meta"><span>${esc(label(GROUPS, r.group) || 'Kaspersky TIP')}</span>${r.published ? `<time datetime="${esc(r.published)}">${esc(dayText(r.published))}</time>` : ''}${r.type ? `<span>${esc(label(TYPES, r.type))}</span>` : ''}</div>
            ${shown.length ? `<div class="kr-tags">${shown.map(t => badge('status', t)).join('')}${tags.length > shown.length ? `<span class="hd-muted">+${tags.length - shown.length} more</span>` : ''}</div>` : ''}</div></article>`;
    };
    /** What went wrong, and the one step that can solve it. */
    function problem(error) {
        const keys = `<button type="button" class="sigma-btn-secondary hd-small" data-kr="keys">Open API Keys</button>`;
        const retry = `<button type="button" class="sigma-btn-secondary hd-small" data-kr="retry">Try Again</button>`;
        const [title, action] = {
            424: ['Kaspersky did not accept the API token', keys], 400: ['The reports could not be requested', keys],
            402: ['No valid license for these reports', retry], 403: ['Your subscription does not include reports', retry],
            451: ['The Kaspersky agreement is not accepted', retry], 429: ['The Kaspersky limit is used up', retry],
        }[error.status] || ['Reports could not be loaded', retry];
        return stateHtml('error', title, error.message, action);
    }
    function render() {
        const list = $('kr-list'), search = state.search, busy = search ? search.loading : state.loading, error = search ? search.error : state.error;
        const rows = matching(), total = rows.length, pager = $('kr-pager');
        $('kr-refresh').disabled = $('kr-fulltext').disabled = busy;
        $('kr-list').setAttribute('aria-busy', String(busy));
        pager.style.display = 'none';
        if (search) $('kr-note').innerHTML = `Full-text search at Kaspersky for “${esc(search.query)}”, all dates. <button type="button" class="tgm-more" data-kr="library">Back to the report list</button>`;
        else if (state.data) $('kr-note').textContent = `Published ${dayText(state.data.start)} to ${dayText(state.data.end)} · Loaded ${formatDate(state.data.loaded_at)}${state.data.truncated ? ' · Kaspersky lists at most 1,000 reports at once, so older ones can be missing. Choose a shorter period to see all.' : ''}`;
        else $('kr-note').textContent = '';
        $('kr-count').textContent = busy || error ? '' : search ? `${plural(total, 'report')} shown${search.total ? ` of ${search.total.toLocaleString()} found` : ''}` : total ? (total === state.data?.items.length ? plural(total, 'report') : `${total.toLocaleString()} of ${plural(state.data.items.length, 'report')} match`) : '';
        if (error && !rows.length) { list.innerHTML = problem(error); return; }
        if (busy && !rows.length || busy && !search) { list.innerHTML = stateHtml('loading', search ? 'Searching Kaspersky reports' : 'Loading Kaspersky reports'); return; }
        if (!total) {
            list.innerHTML = search ? stateHtml('search', 'No matching reports', search.items.length ? 'Try another group or report type.' : 'Kaspersky found no report for this search.')
                : state.data?.items.length ? stateHtml('search', 'No matching reports', 'Try other filters, or search the full text.')
                : stateHtml('search', 'No reports in this period', 'Kaspersky lists only reports that your subscription includes. Try a longer period.');
            return;
        }
        if (search) {
            const more = !search.done && search.items.length < search.total;
            list.innerHTML = rows.map(row).join('') + (error ? problem(error) : more ? `<div class="kr-actions"><button type="button" class="sigma-btn-secondary" data-kr="more" ${busy ? 'disabled' : ''}>${busy ? 'Loading' : 'Load More'}</button></div>` : '');
            return;
        }
        state.page = Math.min(state.page, Math.ceil(total / PAGE));
        list.innerHTML = rows.slice((state.page - 1) * PAGE, state.page * PAGE).map(row).join('');
        window.renderPager(pager, { page: state.page, pageSize: PAGE, total, noun: 'reports', onGo: p => { state.page = p; render(); $('ktip-report-search').scrollIntoView({ block: 'start' }); } });
    }

    // ---- One report ----
    function detailHtml(r) {
        const fact = (name, value) => (value ? `<dt>${name}</dt><dd>${esc(value)}</dd>` : '');
        const part = (title, values, chip = v => badge('status', v)) => (values?.length ? `<h4 class="mantis-section">${title}</h4><div class="kr-tags">${values.map(chip).join('')}</div>` : '');
        const pivot = kind => v => `<button type="button" class="sigma-badge status kr-pivot" data-kr-${kind}="${esc(v)}" title="${kind === 'cve' ? 'Open in Vulnerability Intelligence' : 'Search in Threat Actors'}">${esc(v)}</button>`;
        const languages = [...new Set([...(r.pdf_languages || []), ...(r.summary_languages || [])])];
        const files = FILES.filter(([kind]) => r.partial || (kind === 'pdf' ? r.pdf_languages.length : kind === 'summary' ? r.summary_languages.length : true));
        return `<div class="ca-head"><dl class="hd-meta-list">${fact('Publisher', 'Kaspersky Threat Intelligence Portal')}${fact('Group', label(GROUPS, r.group))}${fact('Report type', label(TYPES, r.type || ''))}${fact('Published', dayText(r.published))}${r.updated?.slice(0, 10) !== r.published?.slice(0, 10) ? fact('Updated', dayText(r.updated)) : ''}${fact('Report ID', r.id)}</dl></div>
            ${r.description ? `<div class="mantis-md ca-body"><p class="kr-text">${esc(r.description)}</p></div>` : '<p class="hd-muted">Kaspersky lists no description for this report.</p>'}
            ${part('Threat actors', r.actors, pivot('actor'))}${part('Malware and tools', r.software)}${part('CVEs', r.cves, pivot('cve'))}${part('Industries', r.industries)}${part('Regions', r.regions)}${part('Tags', r.tags)}
            ${r.partial ? '<div class="kr-actions"><button type="button" class="sigma-btn-secondary" data-kr-details>Load Report Details</button></div>' : ''}
            <h4 class="mantis-section">Report files</h4>
            <p class="hd-muted">A file is requested from Kaspersky only when you download it. It can count toward the download quota of your license, and MANTIS keeps no copy.</p>
            <div class="kr-files">${languages.length > 1 ? `<label class="hd-check">Language <select id="kr-language" class="sigma-filter-select">${languages.map(l => `<option value="${esc(l)}" ${l.toLowerCase() === 'en' ? 'selected' : ''}>${esc(l.toUpperCase())}</option>`).join('')}</select></label>` : ''}
                ${files.map(([kind, name, format]) => `<button type="button" class="sigma-btn-secondary" data-kr-file="${kind}">${icon('download')} ${name} <span class="hd-muted">${format}</span></button>`).join('')}</div>
            <p class="hd-restricted" role="alert"></p>`;
    }
    function openReport(id) {
        let report = (state.search?.items || []).find(r => r.id === id) || state.data?.items.find(r => r.id === id);
        if (!report) return;
        const modal = openModal({ title: report.title, body: detailHtml(report) }), body = modal.querySelector('.mantis-modal-body');
        modal.classList.add('mantis-modal-wide');
        modal.setAttribute('data-ai-withheld', '');
        modal.dataset.krModal = '';
        modal.addEventListener('click', async event => {
            const button = event.target.closest('button'), data = button?.dataset || {};
            const fail = text => { const box = body.querySelector('[role="alert"]'); if (!box) return; box.textContent = text; if (text) box.scrollIntoView({ block: 'nearest' }); };
            if (data.krCve) { modal.mantisClose(true); document.querySelector('.nav-item[data-tab="poc-index"]')?.click(); window.openPocIndexPane?.(data.krCve); }
            else if (data.krActor) { modal.mantisClose(true); window.KnowledgeBase?.pivot('threat-actor', data.krActor); }
            else if (data.krDetails !== undefined) {
                button.disabled = true;
                try {
                    report = await window.ktipFetch(`/api/ktip/reports/${encodeURIComponent(id)}`);
                    if (state.search) state.search.items = state.search.items.map(r => (r.id === id ? report : r));
                    if (modal.isConnected) body.innerHTML = detailHtml(report);
                    render();
                } catch (error) { button.disabled = false; fail(error.message); }
            } else if (data.krFile) {
                fail('');
                const name = FILES.find(f => f[0] === data.krFile)[1];
                if (!await window.mantisConfirm({ title: 'Download from Kaspersky', message: `Request “${name}” of this report? It can count toward the download quota of your license. Your agreement with Kaspersky decides how you may use and share it.`, confirmText: 'Download' })) return;
                button.disabled = true;
                try {
                    const languages = data.krFile === 'summary' ? report.summary_languages : data.krFile === 'pdf' ? report.pdf_languages : [];
                    const wanted = body.querySelector('#kr-language')?.value, language = languages?.includes(wanted) ? wanted : languages?.[0] || '';
                    const file = await window.ktipFetch(`/api/ktip/reports/${encodeURIComponent(id)}/file`, { method: 'POST', file: true, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kind: data.krFile, language }) });
                    const link = document.createElement('a');
                    link.href = URL.createObjectURL(file);
                    link.download = `kaspersky-${id}${{ pdf: '.pdf', summary: '-summary.pdf', yara: '.yar', iocs: '.ioc', suricata: '.rules' }[data.krFile]}`;
                    link.click();
                    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
                } catch (error) { fail(error.message); }
                button.disabled = false;
            }
        });
    }

    // ---- Page ----
    function bind() {
        const page = $('ktip-report-search');
        if (page.dataset.ready) return;
        page.dataset.ready = '1';
        const refilter = () => { state.page = 1; render(); };
        $('kr-search').addEventListener('input', () => { if (state.search) { state.search = null; state.request++; } refilter(); });
        $('kr-group').addEventListener('change', refilter);
        $('kr-type').addEventListener('change', refilter);
        $('kr-form').addEventListener('submit', event => {
            event.preventDefault();
            const query = $('kr-search').value.trim();
            if (query) searchText(query); else $('kr-search').focus();
        });
        $('kr-range').addEventListener('change', () => {
            const custom = $('kr-range').value === 'custom', today = isoDay(Date.now());
            $('kr-dates').hidden = !custom;
            if (!custom) return load();
            $('kr-end').max = $('kr-start').max = today;
            $('kr-start').value ||= isoDay(Date.now() - 30 * DAY);
            $('kr-end').value ||= today;
        });
        $('kr-apply').addEventListener('click', () => load());
        $('kr-refresh').addEventListener('click', () => load(true));
        page.addEventListener('click', event => {
            const report = event.target.closest('[data-kr-report]'), action = event.target.closest('[data-kr]')?.dataset.kr;
            if (report) openReport(report.dataset.krReport);
            else if (action === 'retry') state.search ? searchText(state.search.query, state.search.items.length > 0) : load();
            else if (action === 'more') searchText(state.search.query, true);
            else if (action === 'library') { state.search = null; state.request++; $('kr-search').value = ''; state.page = 1; state.data || state.error ? render() : load(); }
            else if (action === 'keys') { document.querySelector('.nav-item[data-tab="settings"]')?.click(); window.openSettingsSection?.('api'); }
        });
    }
    window.KtipReports = {
        /** Shows what is loaded. Kaspersky is asked only for a new period or token. */
        open() {
            bind();
            const { start, end } = period();
            if (state.loading || state.search || (state.data || state.error) && state.period === `${start}/${end}`) return render();
            load();
        },
        /** Reports of one token are never shown with another one. */
        tokenChanged(token) {
            if (token === state.token) return;
            const visible = !$('ktip-report-search').hidden, request = state.request + 1;
            document.querySelector('[data-kr-modal]')?.mantisClose?.(true);
            state = { ...fresh(), token, request };
            $('kr-list').replaceChildren();
            if (token && visible) this.open();
        },
    };
    window.KtipReports.tokenChanged((localStorage.getItem('ioc_tip_key') || '').trim());
})();

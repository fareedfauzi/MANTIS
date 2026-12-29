// Case Manager: cases, the investigation workspace of one case, and the shared IOC Registry (backend/ti_cases.py).
(() => {
    const pane = document.getElementById('ti-cases-pane');
    if (!pane) return;
    const { escapeHtml: esc, icon, badge, formatDate, formatBytes, safeUrl, copyText, openModal, stateHtml, menuHtml, multiSelect } = window.MantisUtils;
    const T = window.CaseTools, { api, submit, button, options, plural, number, toast, TYPES, ASSESSMENTS, CONFIDENCE, STATUSES } = T, stateBadge = T.state;
    const $ = id => document.getElementById(id);
    const TABS = { overview: ['Overview', 'grid_view'], indicators: ['Indicators', 'fingerprint'], samples: ['Samples', 'bug_report'], ttps: ['TTPs', 'account_tree'], evidence: ['Evidence', 'description'], attribution: ['Attribution', 'balance'], visualizations: ['Visualizations', 'schema'], activity: ['Activity', 'history'] };
    const COUNT = { indicators: 'iocs', samples: 'samples', ttps: 'ttps', evidence: 'evidence', visualizations: 'visualizations' };
    const TOOLS = { diagram: 'Diagram', flowchart: 'Flowchart', mindmap: 'Mindmap', mapchart: 'Map', mermaid: 'Mermaid diagram', chart: 'Chart', markdown: 'Markdown document' };
    const SOURCES = { local: 'Malware Repository', mwdb: 'MWDB', binary_lab: 'AI Binary Analysis Lab' };
    const EVIDENCE = { reference: 'Reference', article: 'Article', vulnerability: 'Vulnerability', ransomware_claim: 'Ransomware claim', ransomware_group: 'Ransomware group', detection_rule: 'Detection rule', intelligence: 'Intelligence record', observation: 'Observation' };
    const fresh = () => ({ q: '', page: 1, size: 25, sort: 'updated' });
    const state = { page: 'cases', caseId: null, tab: 'overview', role: 'analyst', case: null, request: 0, timer: 0, tags: { cases: [], iocs: [] }, more: false,
        views: { cases: { ...fresh(), status: '', tags: [] }, iocs: { ...fresh(), type: '', assessment: '', confidence: '', tags: [], linked: null, from: '', to: '' }, indicators: { ...fresh(), type: '', assessment: '' }, activity: { ...fresh(), kind: '', from: '', to: '' } },
        drafts: {}, editing: false, notesMode: 'split' };
    const muted = text => `<span class="hd-muted">${esc(text)}</span>`;
    const when = value => value ? `<time datetime="${esc(value)}" title="${esc(new Date(value).toLocaleString(undefined, { dateStyle: 'full', timeStyle: 'long' }))}">${esc(formatDate(value))}</time>` : muted('Unknown');
    const chips = (values, limit = 3) => values?.length ? `<span class="mantis-chips">${values.slice(0, limit).map(v => `<span class="mantis-chip">${esc(v)}</span>`).join('')}${values.length > limit ? `<span class="hd-muted" title="${esc(values.slice(limit).join(', '))}">${number(values.length - limit)} more</span>` : ''}</span>` : muted('None');
    const item = (label, glyph, act, data = '', cls = '') => `<button type="button" ${cls ? `class="${cls}"` : ''} data-act="${act}" ${data}>${icon(glyph)} ${esc(label)}</button>`;
    const act = (label, glyph, name, data = '', kind = 'secondary') => button(label, glyph, `data-act="${name}" ${data}`, kind);
    const labelMenu = (label, glyph, items, disabled = false) => disabled ? button(label, glyph, 'disabled title="This case has no indicators"') : `<details class="hd-menu"><summary class="sigma-btn-secondary cm-menu-btn">${icon(glyph)} ${esc(label)} ${icon('keyboard_arrow_down')}</summary><div class="hd-menu-items">${items}</div></details>`;
    const search = (value, hint) => `<div class="sigma-search-wrap">${icon('search')}<input type="text" class="sigma-search-input" data-field="q" value="${esc(value)}" placeholder="${esc(hint)}" aria-label="${esc(hint)}"></div>`;
    const select = (field, label, all, values, chosen, name = v => v) => `<select class="sigma-filter-select" data-field="${field}" aria-label="${esc(label)}">${all ? `<option value="">${esc(all)}</option>` : ''}${options(values, chosen, name)}</select>`;
    const pagerHtml = '<div class="sigma-pagination-bar tgm-pager" id="cm-pager" style="display: none;"><span class="sigma-pagination-info"></span><label class="ri-size">Rows <select id="cm-size" class="sigma-filter-select"><option>10</option><option>25</option><option>50</option><option>100</option></select></label><div class="sigma-pagination-controls"></div></div>';
    const facts = rows => `<dl class="hd-meta-list">${rows.filter(r => r[1]).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`;
    const card = (label, glyph, value, note, attrs) => `<button type="button" class="sigma-stat-card" ${attrs}><span class="info"><h4 class="aof-kpi">${icon(glyph)} ${esc(label)}</h4><p class="number">${value}</p><small>${note}</small></span></button>`;
    const LOADING = '<span class="cm-skeleton" role="status" aria-label="Loading"></span>';
    const confirmed = (title, message, confirmText, danger = false) => window.mantisConfirm({ title, message, confirmText, danger });
    const searchKind = type => ({ ip: 'ip', domain: 'domain', url: 'url', md5: 'hash', sha1: 'hash', sha256: 'hash' })[type];
    const openSearch = ioc => { document.querySelector('.mantis-modal')?.mantisClose(true); window.mantisRunApprovedAction?.({ tab: searchKind(ioc.type), value: ioc.value }); };
    const goTo = tab => document.querySelector(`.nav-item[data-tab="${tab}"]`)?.click();
    const remember = () => { try { sessionStorage.setItem('mantis-case', JSON.stringify({ page: state.page, caseId: state.caseId, tab: state.tab })); } catch { /* the view is just not restored */ } };
    const info = () => ({ id: state.case.id, case_id: state.case.case_id, name: state.case.name });

    // ---- Page frame ----
    function frame({ title, description, actions, meta = '', body }) {
        const main = state.page === 'iocs' ? 'iocs' : 'cases';
        pane.innerHTML = `<header class="page-header"><div class="page-header-main"><div class="page-header-title-row">${icon(main === 'iocs' ? 'fingerprint' : 'folder_managed', 'page-header-icon')}<h1 class="page-header-title">${esc(title)}</h1></div>${description ? `<p class="page-header-description">${esc(description)}</p>` : ''}${meta}</div><div class="page-header-actions">${actions}</div></header>
            <div class="sigma-header-nav ti-nav"><div class="mantis-tabs sigma-nav-tabs">${[['cases', 'Cases', 'folder_open'], ['iocs', 'IOC Registry', 'fingerprint']].map(([id, label, glyph]) => `<button type="button" class="sigma-nav-tab ${main === id ? 'active' : ''}" aria-pressed="${main === id}" data-act="page" data-id="${id}">${icon(glyph)} <span>${label}</span></button>`).join('')}</div></div>
            <div class="sigma-content-area">${body}</div>`;
        crumb();
        remember();
    }
    const crumb = () => { pane.dataset.crumb = state.page === 'case' ? state.case?.case_id || '' : ''; window.dispatchEvent(new Event('mantis:subtab')); };
    function pager(total, noun, name, reload) {
        const v = state.views[name], bar = $('cm-pager');
        if (!bar) return;
        if (!total) { bar.style.display = 'none'; return; }
        window.renderPager(bar, { page: v.page, pageSize: v.size, total, noun, onGo: page => { v.page = page; reload(); bar.parentElement.scrollIntoView({ block: 'start' }); } });
        $('cm-size').value = String(v.size);
        $('cm-size').onchange = event => { v.size = Number(event.target.value); v.page = 1; reload(); };
    }
    /** Loads a list. Only the answer to the latest request is drawn, and the old rows stay visible meanwhile. */
    async function loadList({ name, path, params, noun, reload, draw, empty, none, filtered }) {
        const box = $('cm-list'), v = state.views[name], request = ++state.request;
        if (!box) return;
        if (box.dataset.list === name) box.setAttribute('aria-busy', 'true'); else box.innerHTML = stateHtml('loading', `Loading ${noun}`);
        try {
            const data = await api(`${path}?${new URLSearchParams([...params, ['sort', v.sort], ['limit', v.size], ['offset', (v.page - 1) * v.size]].filter(p => p[1]))}`);
            if (request !== state.request || !box.isConnected) return;
            if (!data.items.length && data.total) { v.page = Math.ceil(data.total / v.size); return reload(); }
            box.dataset.list = name;
            box.innerHTML = data.items.length ? draw(data) : filtered() ? stateHtml('search', none, 'Change or clear the filters.', act('Clear Filters', 'close', 'clear')) : empty();
            pager(data.total, noun, name, reload);
        } catch (error) {
            if (request !== state.request || !box.isConnected) return;
            delete box.dataset.list;
            box.innerHTML = stateHtml('error', `The ${noun} could not be loaded`, error.message, act('Try Again', 'refresh', 'retry'));
            $('cm-pager').style.display = 'none';
        } finally { if (request === state.request) box.removeAttribute('aria-busy'); }
    }
    const clearButton = () => { const el = $('cm-clear'); if (el) el.hidden = !hasFilters(); };
    const hasFilters = () => { const v = state.views[listName()]; return !!v && Object.entries(v).some(([k, x]) => !['page', 'size', 'sort'].includes(k) && (Array.isArray(x) ? x.length : x)); };
    const listName = () => state.page === 'case' ? state.tab : state.page;

    // ---- Cases ----
    function casesPage() {
        const v = state.views.cases;
        frame({ title: 'Case Manager', description: 'Manage investigations, evidence and intelligence findings.', actions: act('New Case', 'add', 'new-case', '', 'primary'),
            body: `<div class="sigma-stats-grid ti-kpis ri-kpis" id="cm-stats" style="--ri-cards:4"></div><div class="tgm-toolbar" id="cm-toolbar">${search(v.q, 'Search case ID, name or linked indicator')}${select('status', 'Status', 'All statuses', STATUSES, v.status)}<div id="cm-tags"></div>${select('sort', 'Sort by', '', ['updated', 'created', 'name'], v.sort, k => ({ updated: 'Last updated', created: 'Newest first', name: 'Case name' })[k])}${button('Clear Filters', 'close', 'id="cm-clear" data-act="clear" hidden')}</div><div id="cm-list"></div>${pagerHtml}` });
        caseStats();
        loadCases();
    }
    async function caseStats() {
        const box = $('cm-stats'), v = state.views.cases;
        const draw = s => { box.innerHTML = card('Total Cases', 'folder_open', s ? number(s.total) : LOADING, 'All investigations', `data-act="status" data-id="" aria-pressed="${!v.status}"`) + card('Open Cases', 'schedule', s ? number(s.statuses.Open) : LOADING, s ? `${number(s.statuses.Investigating)} more under investigation` : '', `data-act="status" data-id="Open" aria-pressed="${v.status === 'Open'}"`)
            + card('Closed Cases', 'check_circle', s ? number(s.statuses.Closed) : LOADING, s ? `${window.MantisUtils.shareText(s.statuses.Closed, s.total)} of all cases` : '', `data-act="status" data-id="Closed" aria-pressed="${v.status === 'Closed'}"`) + card('Linked IOCs', 'fingerprint', s ? number(s.linked_iocs) : LOADING, s ? `Unique indicators in ${plural(s.ioc_links, 'case link')}` : '', 'data-act="page" data-id="iocs"'); };
        if (!state.stats) draw(null); else draw(state.stats);
        try {
            state.stats = await api('/cases/stats');
            if (!box.isConnected) return;
            draw(state.stats);
            tagFilter('cases', state.stats.tags);
        } catch { if (box.isConnected) { state.stats = null; box.innerHTML = `<p class="hd-alert error" style="grid-column:1/-1">${icon('error')} <span>The case statistics could not be loaded.</span></p>`; } }
    }
    function tagFilter(name, tags) {
        const box = $('cm-tags'), v = state.views[name];
        state.tags[name] = tags.map(t => t.tag);
        if (box && !box.querySelector('[open]')) multiSelect(box, { label: 'tags', options: tags.map(t => ({ value: t.tag, label: t.tag, count: t.count })), selected: v.tags, onChange: values => { v.tags = values; v.page = 1; reload(); } });
    }
    const loadCases = () => { const v = state.views.cases; clearButton(); return loadList({ name: 'cases', path: '/cases', noun: 'cases', reload: loadCases, params: [['q', v.q], ['status', v.status], ...v.tags.map(t => ['tag', t])], filtered: hasFilters, none: 'No case matches',
        empty: () => stateHtml('empty', 'No investigation cases yet.', 'Create a case to collect indicators, evidence and findings in one place.', act('Create Case', 'add', 'new-case', '', 'primary')),
        draw: d => `<div class="hd-table-wrap" tabindex="0" role="region" aria-label="Scrollable investigation records"><table class="hd-table cm-table"><thead><tr><th>Case</th><th>Status</th><th>Tags</th><th class="hd-num">IOCs</th><th>Created by</th><th>Last updated</th><th>Actions</th></tr></thead><tbody>${d.items.map(c => `<tr data-row="case" data-id="${c.id}">
            <td><button type="button" class="ti-linkbtn cm-name" title="${esc(c.name)}" data-act="open-case" data-id="${c.id}">${esc(c.name)}</button><small class="hd-mono hd-muted">${esc(c.case_id)}</small></td><td>${stateBadge(c.status)}</td><td>${chips(c.tags)}</td><td class="hd-num">${number(c.ioc_count)}</td><td>${esc(c.created_by)}</td><td class="cm-nowrap">${when(c.updated_at)}</td>
            <td><div class="sgm-row-actions">${menuHtml(item('Open Case', 'folder_open', 'open-case', `data-id="${c.id}"`) + item('Edit Details', 'edit', 'edit-case', `data-id="${c.id}"`) + item('Copy Case ID', 'content_copy', 'copy', `data-value="${esc(c.case_id)}"`) + item('Change Status', 'sync', 'change-status', `data-id="${c.id}"`) + removeItem(c.id))}</div></td></tr>`).join('')}</tbody></table></div>` }); };
    const removeItem = id => state.role === 'admin' ? item('Delete Case', 'delete', 'delete-case', `data-id="${id}"`, 'danger') : '';

    function caseDialog(c = null) {
        const modal = openModal({ title: c ? 'Edit Case' : 'New Case', tag: c ? `<span class="hd-muted hd-mono">${esc(c.case_id)}</span>` : '', body: `<form class="cm-form" novalidate><label class="cm-field"><span class="cm-label">Case name</span><input type="text" class="hd-input" name="name" maxlength="200" autocomplete="off" value="${esc(c?.name || '')}" autofocus><small class="cm-invalid" hidden>Enter a case name.</small></label>
            <label class="cm-field"><span class="cm-label">Description <small>What this investigation is about</small></span><textarea class="hd-input" name="description" rows="4" maxlength="10000">${esc(c?.description || '')}</textarea></label>
            <label class="cm-field"><span class="cm-label">Visibility</span><select class="sigma-filter-select" name="visibility"><option value="shared">Shared</option><option value="private" ${c?.visibility === 'private' ? 'selected' : ''}>Private</option></select><small class="hd-muted">Private hides the case. Its indicators are in the shared IOC Registry, without the name of the case.</small></label><label class="cm-field"><span class="cm-label">Status</span><select class="sigma-filter-select" name="status">${options(STATUSES, c?.status || 'Open')}</select></label><div class="cm-field"><span class="cm-label">Tags <small>Optional</small></span><div data-tags></div></div><p class="hd-alert error cm-error" role="alert" hidden></p></form>`,
            footer: `${button('Cancel', '', 'data-modal-close')}${button(c ? 'Save Changes' : 'Create Case', '', 'data-save', 'primary')}` });
        const form = modal.querySelector('form'), tags = T.tagInput(modal.querySelector('[data-tags]'), c?.tags, state.tags.cases), save = modal.querySelector('[data-save]');
        form.addEventListener('submit', event => { event.preventDefault(); save.click(); });
        form.elements.name.addEventListener('input', () => { modal.querySelector('.cm-invalid').hidden = true; });
        save.addEventListener('click', () => {
            const body = { name: form.elements.name.value.trim(), description: form.elements.description.value.trim(), status: form.elements.status.value, visibility: form.elements.visibility.value, tags: tags.value };
            if (!body.name) { modal.querySelector('.cm-invalid').hidden = false; return form.elements.name.focus(); }
            submit(modal, save, async () => {
                if (c) body.expected = Object.fromEntries(['name', 'description', 'status', 'visibility', 'tags'].map(k => [k, c[k]]));
                const saved = await api(c ? `/cases/${c.id}` : '/cases', c ? 'PATCH' : 'POST', body);
                modal.mantisClose(true);
                toast(c ? 'Case saved' : `${saved.case_id} created`);
                state.stats = null;
                if (c) refresh(); else openCase(saved.id, 'overview');
            });
        });
    }
    function statusDialog(c) {
        const modal = openModal({ title: 'Change Status', body: `<div class="cm-form"><p>${esc(c.name)} <span class="hd-mono hd-muted">${esc(c.case_id)}</span></p><label class="cm-field"><span class="cm-label">Status</span><select class="sigma-filter-select" name="status" autofocus>${options(STATUSES, c.status)}</select></label><p class="hd-alert error cm-error" role="alert" hidden></p></div>`, footer: `${button('Cancel', '', 'data-modal-close')}${button('Save', '', 'data-save', 'primary')}` });
        modal.querySelector('[data-save]').addEventListener('click', event => submit(modal, event.currentTarget, async () => {
            await api(`/cases/${c.id}`, 'PATCH', { status: modal.querySelector('select').value, expected: { status: c.status } });
            modal.mantisClose(true); toast('Status saved'); state.stats = null; refresh();
        }));
    }
    async function deleteCase(id) {
        const c = await api(`/cases/${id}/overview`);
        if (!await confirmed('Delete case', `Permanently delete "${c.name}" (${c.case_id})? Its notes, evidence records and links are deleted. Shared indicators, samples and visualizations stay.`, 'Delete Case', true)) return;
        const result = await api(`/cases/${id}`, 'DELETE');
        delete state.drafts[id];
        if (result.cleanup_warnings?.length) {
            toast('Case deleted. Some references still need to be unlinked.', 'error');
            if (await confirmed('Retry case cleanup', 'Retry unlinking stored references to the deleted case?', 'Retry')) {
                const cleanup = await api(`/deleted-cases/${id}/retry-cleanup`, 'POST');
                toast(cleanup.cleanup_warnings?.length ? 'Some references still need cleanup.' : 'Case references unlinked.',
                    cleanup.cleanup_warnings?.length ? 'error' : undefined);
            }
        } else toast('Case deleted');
        state.stats = null;
        if (state.page === 'case') { state.page = 'cases'; state.caseId = null; }
        refresh();
    }

    // ---- Case workspace ----
    const savedTabs = {};
    async function openCase(id, tab) {
        if (pane.style.display === 'none') { state.restoring = true; goTo('ti-cases'); state.restoring = false; }
        id = Number(id);
        const same = state.caseId === id;
        state.page = 'case'; state.caseId = id; state.tab = tab || savedTabs[id] || 'overview';
        if (!same) { state.case = null; state.editing = !!state.drafts[id]; for (const name of ['indicators', 'activity']) state.views[name] = { ...state.views[name], ...fresh(), size: state.views[name].size, type: '', assessment: '', kind: '', from: '', to: '' }; state.match = ''; }
        await casePage();
    }
    async function casePage() {
        const id = state.caseId, request = ++state.request;
        savedTabs[id] = state.tab;
        if (!state.case) frame({ title: 'Case', actions: act('Back to Cases', 'arrow_back', 'page', 'data-id="cases"'), body: stateHtml('loading', 'Loading case') });
        try {
            const c = await api(`/cases/${id}/overview`);
            if (request !== state.request || state.page !== 'case') return;
            state.case = c;
        } catch (error) {
            if (request !== state.request) return;
            state.case = null;
            return frame({ title: 'Case', actions: act('Back to Cases', 'arrow_back', 'page', 'data-id="cases"'), body: stateHtml('error', error.status === 404 ? 'This case does not exist' : 'The case could not be loaded', error.message, act('Try Again', 'refresh', 'retry')) });
        }
        const c = state.case;
        frame({ title: c.name, meta: `<div class="cm-meta"><span class="hd-mono">${esc(c.case_id)}</span>${stateBadge(c.status)}<span>Created by ${esc(c.created_by)}, ${when(c.created_at)}</span><span>Updated by ${esc(c.updated_by)}, ${when(c.updated_at)}</span>${c.tags.length ? chips(c.tags, 8) : ''}</div>`,
            actions: act('Back to Cases', 'arrow_back', 'page', 'data-id="cases"') + act('Edit Case', 'edit', 'edit-case', `data-id="${id}"`) + act('Generate Report', 'article', 'report', '', 'primary') + menuHtml(item('Copy Case ID', 'content_copy', 'copy', `data-value="${esc(c.case_id)}"`) + item('Change Status', 'sync', 'change-status', `data-id="${id}"`) + item('Link Related Case', 'link', 'link-case') + item('Create Relationship Diagram', 'schema', 'visualize-case', 'data-id="diagram"') + item('Create DFIR Timeline', 'history', 'visualize-case', 'data-id="timeline"') + removeItem(id)),
            body: `<nav class="mantis-tabs cm-tabs" role="tablist" aria-label="Case sections">${Object.entries(TABS).map(([key, [label, glyph]]) => `<button type="button" role="tab" id="cm-tab-${key}" aria-controls="cm-section" data-act="tab" data-id="${key}">${icon(glyph)} ${label}${COUNT[key] ? ` <small>${number(c.counts[COUNT[key]])}</small>` : ''}</button>`).join('')}</nav><div id="cm-section" role="tabpanel"></div>` });
        section();
    }
    async function visualizeCase(mode) {
        const id = state.caseId;
        const inputs = await api(`/cases/${id}/visualization-inputs`);
        if (id !== state.caseId) return;
        const timeline = mode === 'timeline';
        const options = timeline ? [
            ...inputs.evidence.map(row => ({ ...row, label: row.title, kind: 'Evidence' })),
            ...inputs.activity.map(row => ({ ...row, label: row.action, kind: 'Activity' }))
        ] : [
            ...inputs.iocs.map(row => ({ ...row, label: window.MantisUtils.defangIoc(row.value), kind: 'Indicator', reference: `IOC ${row.id} · ${row.type} ${row.case_assessment || ''} ${row.case_confidence || ''}` })),
            ...inputs.samples.map(row => ({ ...row, label: row.filename || row.sha256, kind: 'Sample', reference: row.sha256 })),
            ...inputs.ttps.map(key => ({ label: key, kind: 'ATT&CK technique', reference: key })),
            ...inputs.related_cases.map(row => ({ ...row, label: row.name, kind: 'Related case', reference: `TI-${String(row.id).padStart(6, '0')} · ${row.reason || 'No rationale recorded'}` }))
        ];
        const title = `${inputs.case_id} ${timeline ? 'DFIR timeline' : 'relationship diagram'}`;
        const modal = openModal({
            title,
            body: options.length ? `<div class="cm-form"><p class="hd-muted">Select the case records to include in the editable visualization.</p>${options.map((row, i) => `<label class="hd-check"><input type="checkbox" value="${i}"><span><strong>${esc(row.kind)}</strong> ${esc(row.label)}</span></label>`).join('')}<p class="hd-alert error cm-error" role="alert" hidden></p></div>` : stateHtml('empty', 'No eligible records'),
            footer: button('Cancel', '', 'data-modal-close') + (options.length ? button('Create Visualization', 'schema', 'data-generate', 'primary') : '')
        });
        const control = modal.querySelector('[data-generate]');
        control?.addEventListener('click', () => T.submit(modal, control, async () => {
            const chosen = [...modal.querySelectorAll('input:checked')].map(input => options[Number(input.value)]);
            if (!chosen.length || chosen.length > 30) throw new Error('Select between 1 and 30 records.');
            const payload = timeline ? caseTimeline(title, chosen) : caseDiagram(title, inputs.name, chosen);
            await window.MantisStudio.openWithGeneratedDocument(timeline ? 'mermaid' : 'diagram', title, payload, id);
            modal.mantisClose?.(true);
        }));
    }

    function caseDiagram(title, name, records) {
        const node = (id, label, sub, x, y) => ({ id, type: 'workstation', label: String(label).slice(0, 80), sub: String(sub || '').slice(0, 110), x, y, color: '#facc15', status: 'none' });
        const nodes = [node('case', name, 'Case record', 140, 140)];
        const edges = records.map((row, i) => {
            const id = `record-${i}`;
            nodes.push(node(id, row.label, row.reference, 470 + 320 * Math.floor(i / 6), 120 + 135 * (i % 6)));
            return { id: `association-${i}`, from: 'case', to: id, label: row.kind, color: '#94a3b8', dir: 'none', width: 1.5 };
        });
        return { title, nodes, edges, source_records: records };
    }

    function caseTimeline(title, records) {
        const events = [];
        const safe = value => String(value || '').replace(/[^\p{L}\p{N} _.,()[\]-]/gu, ' ').replace(/\s+/g, ' ').trim().slice(0, 160);
        for (const row of records) {
            const dates = row.kind === 'Activity'
                ? [['Activity', row.created_at]]
                : [['Published', row.published_at], ['Collected', row.collected_at]];
            const known = dates.filter(([, time]) => /^\d{4}-\d{2}-\d{2}(?:T.*)?$/.test(time || '') && Number.isFinite(Date.parse(time)));
            const context = [row.label, row.source, row.record_id || row.id, row.kind === 'Evidence' ? (row.verified ? 'Analyst verified' : 'Source reported') : ''].filter(Boolean).join(' · ');
            for (const [kind, time] of known.length ? known : [['Time unknown', '']]) {
                events.push({ time, label: safe(`${kind} ${time.includes('T') ? time : ''} ${context}`) });
            }
        }
        events.sort((a, b) => (Date.parse(a.time) || Infinity) - (Date.parse(b.time) || Infinity));
        const lines = events.map(row => `    ${row.time.slice(0, 10) || 'Date unknown'} : ${row.label}`);
        return { title, code: ['timeline', `    title ${safe(title)}`, ...lines].join('\n'), source_records: records };
    }

    function section() {
        const c = state.case;
        savedTabs[c.id] = state.tab;
        pane.querySelectorAll('.cm-tabs [role=tab]').forEach(b => { const on = b.dataset.id === state.tab; b.classList.toggle('active', on); b.setAttribute('aria-selected', String(on)); });
        $('cm-section').setAttribute('aria-labelledby', `cm-tab-${state.tab}`);
        remember();
        SECTIONS[state.tab]($('cm-section'), c);
    }
    /** Draws a section that comes from one request. A section that was left meanwhile is not drawn. */
    async function loadSection(box, title, load, draw) {
        const tab = state.tab, id = state.caseId;
        box.innerHTML = stateHtml('loading', `Loading ${title}`);
        try { const data = await load(); if (box.isConnected && tab === state.tab && id === state.caseId) draw(data); } catch (error) { if (box.isConnected && tab === state.tab) box.innerHTML = stateHtml('error', `The ${title} could not be loaded`, error.message, act('Try Again', 'refresh', 'retry')); }
    }
    const heading = (title, note, actions = '') => `<div class="hd-action-row cm-head"><div><h2>${esc(title)}</h2>${note ? `<p class="hd-muted">${esc(note)}</p>` : ''}</div>${actions ? `<div class="hd-pane-actions">${actions}</div>` : ''}</div>`;
    const VERB = { created: 'created the case', updated: 'updated the case', 'linked IOC': 'linked an indicator', 'unlinked IOC': 'unlinked an indicator', 'added to IOC note': 'added to an indicator note', 'updated IOC note': 'updated an indicator note', 'imported IOCs': 'imported indicators', 'changed shared IOC': 'changed a shared indicator', 'replaced IOC': 'replaced an indicator', 'IOC deleted from registry': 'deleted an indicator from the registry', 'saved IOC enrichment': 'saved an intelligence record',
        'linked sample': 'linked a sample', 'unlinked sample': 'unlinked a sample', 'linked Binary Lab analysis': 'linked a Malware Analysis job', 'added evidence': 'added evidence', 'updated evidence': 'updated evidence', 'removed evidence': 'removed evidence', 'linked visualization': 'linked a visualization', 'unlinked visualization': 'unlinked a visualization', 'linked case': 'linked a related case', 'unlinked case': 'unlinked a related case' };
    const GLYPH = [[/visualization/, 'schema'], [/sample|Binary/, 'bug_report'], [/IOC/, 'fingerprint'], [/evidence/, 'description'], [/case$/, 'link'], [/created/, 'add'], [/./, 'edit']];
    const details = a => a.action === 'updated' ? a.details.replace(/\bttps\b/, 'techniques').replace(/^./, x => x.toUpperCase()) : a.details;
    const entry = a => `<li class="cm-event">${icon(GLYPH.find(([test]) => test.test(a.action))[1])}<div><p><strong>${esc(a.actor)}</strong> ${esc(VERB[a.action] || a.action)}</p>${a.details ? `<p class="hd-muted cm-break">${esc(details(a))}</p>` : ''}</div>${when(a.created_at)}</li>`;
    const relatedRow = r => `<div class="ti-row"><span class="ti-row-main"><strong><button type="button" class="ti-linkbtn" data-act="open-case" data-id="${r.id}">${esc(r.name)}</button></strong><small><span class="hd-mono">${esc(r.case_id)}</span>${r.reason ? ` ${esc(r.reason)}` : ''}</small></span><span class="ti-row-side sgm-row-actions">${stateBadge(r.status)}<button type="button" class="sgm-icon-btn" title="Unlink case" aria-label="Unlink case" data-act="unlink-case" data-id="${r.id}">${icon('link_off')}</button></span></div>`;

    const SECTIONS = {
        attribution(box, c) {
            box.innerHTML = '<div></div>';
            window.AgenticAnalysis?.mount(box.firstElementChild, 'threat_attribution', { case_id: c.id }, info());
        },
        overview(box, c) {
            const kpi = (label, key) => card(label, TABS[key][1], number(c.counts[COUNT[key]]), 'View details', `data-act="tab" data-id="${key}"`);
            box.innerHTML = `<div class="sigma-stats-grid ti-kpis ri-kpis" style="--ri-cards:4">${kpi('Indicators', 'indicators')}${kpi('Malware Samples', 'samples')}${kpi('ATT&CK Techniques', 'ttps')}${kpi('Visualizations', 'visualizations')}</div>
                <div class="cm-columns"><div><section class="sigma-panel ti-panel"><div class="ti-panel-head"><h4>Description</h4></div>${c.description ? `<p class="cm-text">${esc(c.description)}</p>` : `<p class="hd-muted">No description yet. Edit the case to say what is investigated and why.</p>`}</section>
                    <section class="sigma-panel ti-panel" id="cm-notes"></section></div>
                <aside><section class="sigma-panel ti-panel"><div class="ti-panel-head"><h4>Case Information</h4></div>${facts([['Status', stateBadge(c.status)], ['Visibility', esc(c.visibility === 'private' ? 'Private' : 'Shared')], ['Tags', chips(c.tags, 20)], ['Created by', esc(c.created_by)], ['Created', when(c.created_at)], ['Updated by', esc(c.updated_by)], ['Updated', when(c.updated_at)]])}</section>
                    <section class="sigma-panel ti-panel"><div class="ti-panel-head"><h4>Related Cases</h4>${button('Link Case', 'link', 'data-act="link-case"')}</div>${c.related_cases.map(relatedRow).join('') || '<p class="hd-muted">No related cases.</p>'}</section>
                    <section class="sigma-panel ti-panel"><div class="ti-panel-head"><h4>Recent Activity</h4><button type="button" class="ti-all" data-act="tab" data-id="activity">View All ${icon('chevron_right')}</button></div><ol class="cm-events">${c.activity.map(entry).join('')}</ol></section></aside></div>`;
            notes();
            const extras = document.createElement('section');
            extras.className = 'sigma-panel ti-panel';
            extras.innerHTML = `<div class="ti-panel-head"><h4>Linked intelligence</h4>${button('Link Entity', 'link', 'data-act="link-entity"')}</div>
                ${(c.entities || []).map(e => `<div class="tgm-toolbar">${button(e.entity_name, '', `data-act="open-entity" data-key="${esc(e.entity_id)}"`)}<small>${esc(e.note || '')}</small>${button('Remove', '', `data-act="unlink-entity" data-id="${e.id}"`)}</div>`).join('')}
                <h4>Case overlap suggestions</h4><div data-cm-suggestions role="status">Checking case overlap</div>`;
            box.querySelector('aside').append(extras);
            api(`/cases/${c.id}/suggestions`).then(({items}) => {
                if (!extras.isConnected) return;
                extras.querySelector('[data-cm-suggestions]').innerHTML = items.map(other => `<div class="tgm-toolbar"><span>${esc(other.name)} ? ${esc(other.reason)}</span>
                    ${button('Link Case', 'link', `data-act="link-suggestion" data-id="${other.id}" data-reason="${esc(other.reason)}"`)}</div>`).join('') || '<p class="hd-muted">No visible overlapping cases.</p>';
            }).catch(() => { extras.querySelector('[data-cm-suggestions]').textContent = 'Case suggestions are unavailable.'; });
        },
        indicators(box, c) {
            const v = state.views.indicators, none = !c.counts.iocs;
            box.innerHTML = `${heading('Indicators', 'Case assessments and context apply here. Registry defaults are shared.', act('Add Indicator', 'add', 'add-ioc', '', 'primary') + act('Bulk Add', 'list', 'import') + act('Link Existing', 'link', 'link-ioc') + labelMenu('Correlate', 'hub', item('Match AOF Intelligence', 'smart_toy', 'match-aof') + item('Match NetAPI feeds', 'lan', 'match-netapi'), none) + labelMenu('Export', 'download', item('Export CSV', 'table_view', 'export', 'data-id="csv"') + item('Export JSON', 'data_object', 'export', 'data-id="json"') + item('Export STIX 2.1', 'data_object', 'export', 'data-id="stix"') + item('Export Defanged CSV', 'table_view', 'export', 'data-id="csv" data-defang="true"'), none))}
                <div id="cm-match"></div>${none ? '' : `<div class="tgm-toolbar" id="cm-toolbar">${search(v.q, 'Search indicator, description or context')}${select('type', 'Type', 'All types', Object.keys(TYPES), v.type, t => TYPES[t])}${select('assessment', 'Assessment', 'All assessments', ASSESSMENTS, v.assessment)}${button('Clear Filters', 'close', 'id="cm-clear" data-act="clear" hidden')}</div>`}<div id="cm-list"></div>${pagerHtml}`;
            loadIndicators();
        },
        samples(box, c) {
            loadSection(box, 'samples', () => api(`/cases/${c.id}/samples`), ({ items }) => {
                state.samples = items;
                const rows = items.map((s, i) => {
                    const analyses = s.metadata.analyses || [], r = s.repository;
                    return `<tr><td><button type="button" class="ti-linkbtn hd-mono" title="${esc(s.sha256)}" data-act="sample" data-id="${i}">${esc(s.sha256.slice(0, 16))}…${esc(s.sha256.slice(-8))}</button></td><td><span class="cm-break">${esc(s.filename || 'Unknown')}</span></td><td>${esc(r?.file_type || s.metadata.file_type || 'Unknown')}</td><td class="cm-nowrap">${s.size ? esc(formatBytes(s.size)) : muted('Unknown')}</td><td>${r?.malware_family || s.metadata.malware_family ? esc(r?.malware_family || s.metadata.malware_family) : muted('Not set')}</td>
                    <td>${esc(SOURCES[s.source] || s.source)}${s.source === 'local' && !r ? ` ${badge('medium', 'No longer in repository')}` : ''}</td><td>${analyses.length ? analyses.map(a => `<span class="cm-nowrap">${badge(a.status === 'complete' ? 'valid' : a.status === 'deleted' ? 'neutral' : 'medium', a.status === 'complete' ? 'Analyzed' : a.status === 'deleted' ? 'Analysis deleted' : a.status)}</span>`).join(' ') : muted('Not linked')}</td>
                    <td><div class="sgm-row-actions">${menuHtml(item('View Metadata', 'visibility', 'sample', `data-id="${i}"`) + analyses.filter(a => a.status !== 'deleted').map(a => item(`Open Analysis ${analyses.length > 1 ? a.job_id : ''}`.trim(), 'memory', 'open-analysis', `data-id="${esc(a.job_id)}" data-index="${Number(a.sample_index || 0)}"`)).join('') + item('Copy SHA-256', 'content_copy', 'copy', `data-value="${esc(s.sha256)}"`) + (s.source === 'binary_lab' ? '' : item('Download Protected ZIP', 'folder_zip', 'download-sample', `data-id="${i}"`)) + item('Unlink from Case', 'link_off', 'unlink-sample', `data-id="${i}"`, 'danger'))}</div></td></tr>`;
                }).join('');
                box.innerHTML = `${heading('Samples', 'References to stored samples. MANTIS never runs or unpacks them here.', act('Upload Sample', 'upload', 'upload-sample', '', 'primary') + act('Link from Repository', 'link', 'link-sample') + act('Link from MWDB', 'cloud_download', 'link-mwdb'))}<input type="file" id="cm-sample-file" hidden>
                    ${items.length ? `<div class="hd-table-wrap" tabindex="0" role="region" aria-label="Scrollable investigation records"><table class="hd-table cm-table"><thead><tr><th>SHA-256</th><th>Filename</th><th>File type</th><th>Size</th><th>Malware family</th><th>Source</th><th>Analysis</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table></div>` : stateHtml('empty', 'No samples in this case', 'Upload a sample, or link one from the Malware Repository, MWDB or a Binary Lab analysis.')}`;
            });
        },
        ttps(box, c) {
            loadSection(box, 'techniques', async () => { const [known, evidence] = await Promise.all([c.ttps.length ? api(`/techniques?ids=${encodeURIComponent(c.ttps.join(','))}`) : { items: [], available: true }, api(`/cases/${c.id}/evidence`)]); return { known, evidence }; }, ({ known, evidence }) => {
                const names = Object.fromEntries(known.items.map(t => [t.id, t]));
                box.innerHTML = `${heading('MITRE ATT&CK Techniques', 'Mapped by analysts. Evidence supports a technique when an evidence record names it.', act('Add Technique', 'add', 'add-ttp', '', 'primary'))}${known.available ? '' : `<p class="hd-alert">${icon('info')} <span>The ATT&CK data is not in this installation yet, so names and tactics are not shown. Knowledge Base downloads it.</span></p>`}
                    ${c.ttps.length ? `<div class="hd-table-wrap" tabindex="0" role="region" aria-label="Scrollable investigation records"><table class="hd-table cm-table"><thead><tr><th>Technique</th><th>Name</th><th>Tactic</th><th>Supporting evidence</th><th>Actions</th></tr></thead><tbody>${c.ttps.map(id => { const t = names[id], support = evidence.items.filter(e => e.ttps.includes(id)); return `<tr><td class="hd-mono">${esc(id)}</td><td>${t ? esc(t.name) : muted('Not in the local ATT&CK data')}</td><td class="cm-cap">${t?.tactics.length ? esc(t.tactics.join(', ')) : muted('Unknown')}</td><td>${support.length ? support.map(e => `<button type="button" class="ti-linkbtn" data-act="evidence" data-id="${e.id}">${esc(e.title)}</button>${e.note ? `<small class="hd-muted cm-block">${esc(e.note)}</small>` : ''}`).join('') : muted('None linked')}</td>
                    <td><div class="sgm-row-actions">${menuHtml(item('Add Supporting Evidence', 'add', 'add-evidence', `data-ttp="${esc(id)}"`) + item('Change Technique', 'edit', 'edit-ttp', `data-id="${esc(id)}"`) + (safeUrl(t?.url) ? `<a href="${esc(t.url)}" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} Open in MITRE ATT&CK</a>` : '') + item('Remove Technique', 'delete', 'remove-ttp', `data-id="${esc(id)}"`, 'danger'))}</div></td></tr>`; }).join('')}</tbody></table></div>` : stateHtml('empty', 'No techniques mapped', 'Add the ATT&CK techniques that the evidence of this case supports.')}`;
                state.evidence = evidence.items;
            });
        },
        evidence(box, c) {
            const filters = state.evidenceFilters?.caseId === c.id ? state.evidenceFilters : (state.evidenceFilters = {caseId:c.id,q:'',kind:'',source:'',verified:'all',sort:'newest'});
            const params = new URLSearchParams(Object.entries(filters).filter(([key,value]) => key !== 'caseId' && value));
            loadSection(box, 'evidence', () => api(`/cases/${c.id}/evidence?${params}`), data => {
                state.evidence = data.items;
                const v = state.evidencePage ||= { page: 1, size: 25 }, all = [...data.items, ...data.references.map(value => ({ plain: value }))];
                const row = e => e.plain !== undefined ? `<tr><td>${safeUrl(e.plain) ? `<a class="tgm-link cm-break" href="${esc(safeUrl(e.plain))}" target="_blank" rel="noopener noreferrer">${esc(e.plain)} ${icon('open_in_new')}</a>` : `<span class="cm-break">${esc(e.plain)}</span>`}</td><td>Reference</td><td>${muted('Not recorded')}</td><td>${muted('Not recorded')}</td><td>${muted('Not recorded')}</td><td>${muted('None')}</td><td><div class="sgm-row-actions">${menuHtml(item('Copy Reference', 'content_copy', 'copy', `data-value="${esc(e.plain)}"`) + item('Remove from Case', 'delete', 'remove-reference', `data-value="${esc(e.plain)}"`, 'danger'))}</div></td></tr>`
                    : `<tr data-row="evidence" data-id="${e.id}"${[e.source, ...[].concat(e.snapshot.sources || [])].some(name => window.MantisUtils.aiWithheld(name)) ? ' data-ai-withheld' : ''}><td><button type="button" class="ti-linkbtn cm-name" data-act="evidence" data-id="${e.id}">${esc(e.title)}</button><small class="hd-muted">${Object.keys(e.snapshot).length ? 'Context saved in MANTIS' : e.url ? 'External reference' : 'Recorded in this case'}</small>${e.origin?.state === 'deleted' ? badge('medium', 'Original deleted', e.origin.text) : ''}</td><td>${esc(EVIDENCE[e.kind] || e.kind)}</td><td>${e.source ? esc(sourceName(e)) : muted('Not stated')}</td><td>${e.verified ? badge('valid', 'Verified') : badge('neutral', 'Reported')}</td><td class="cm-nowrap">${when(e.created_at)}</td><td><span class="cm-clamp">${e.note ? esc(e.note) : muted('None')}</span></td>
                    <td><div class="sgm-row-actions">${menuHtml(item('View Details', 'visibility', 'evidence', `data-id="${e.id}"`) + item('Edit', 'edit', 'edit-evidence', `data-id="${e.id}"`) + (safeUrl(e.url) ? `<a href="${esc(safeUrl(e.url))}" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} Open Reference</a>` : '') + item('Remove from Case', 'delete', 'remove-evidence', `data-id="${e.id}"`, 'danger'))}</div></td></tr>`;
                const binaryEvidence = data.items.filter(row => row.source === 'Binary Lab'
                    && /^[a-f0-9]{64}$/.test(row.snapshot?.sha256 || '')).slice(0, 24);
                const diagram = async button => {
                    button.disabled = true;
                    try {
                        const code = ['flowchart LR'];
                        const samples = new Map();
                        const label = text => String(text).replace(/[^a-zA-Z0-9 .:_-]/g, ' ').slice(0, 104);
                        binaryEvidence.forEach((row, index) => {
                            const sha = row.snapshot.sha256;
                            if (!samples.has(sha)) {
                                const id = `sample${samples.size}`;
                                samples.set(sha, id);
                                code.push(`  ${id}["Sample ${sha.slice(0, 16)}"]`);
                            }
                            const edge = row.snapshot.confidence === 'candidate' ? 'candidate string' : 'static evidence';
                            code.push(`  ${samples.get(sha)} -->|${edge}| evidence${index}["${label(row.title)}"]`);
                        });
                        const title = 'Binary Lab evidence';
                        const doc = await window.MantisStudio.api.create({
                            tool_type: 'mermaid', title, case_id: c.id, payload: { title, code: code.join('\n') },
                        });
                        await window.MantisStudio.openDocumentInStudio(doc.id);
                    } catch (error) {
                        toast(error.message);
                    } finally {
                        button.disabled = false;
                    }
                };
                const draw = () => {
                    box.innerHTML = `${heading('Evidence', 'Reported records repeat what a source says. Verified records were confirmed by an analyst.', act('Add Evidence', 'add', 'add-evidence', '', 'primary'))}${all.length ? `<div class="hd-table-wrap" tabindex="0" role="region" aria-label="Scrollable investigation records"><table class="hd-table cm-table"><thead><tr><th>Evidence</th><th>Type</th><th>Source</th><th>State</th><th>Added</th><th>Analyst context</th><th>Actions</th></tr></thead><tbody>${all.slice((v.page - 1) * v.size, v.page * v.size).map(row).join('')}</tbody></table></div>${pagerHtml}` : stateHtml('empty', 'No evidence in this case', 'Add a reference here, or choose Add to Case in CTI Articles, Vulnerability Intel, Ransomware Intelligence or a rule library.')}`;
                    box.insertAdjacentHTML('afterbegin', `<form class="tgm-toolbar" data-cm-evidence-filters>
                        <input type="search" class="hd-input" aria-label="Search evidence" name="q" value="${esc(filters.q)}" placeholder="Search evidence">
                        <input type="search" class="hd-input" aria-label="Evidence source" name="source" value="${esc(filters.source)}" placeholder="Source">
                        <select class="sigma-filter-select" aria-label="Evidence type" name="kind"><option value="">All types</option>${Object.entries(EVIDENCE).map(([key,label]) => `<option value="${esc(key)}" ${key === filters.kind ? 'selected' : ''}>${esc(label)}</option>`).join('')}</select>
                        <select class="sigma-filter-select" aria-label="Verification" name="verified">${options(['all','yes','no'], filters.verified)}</select>
                        <select class="sigma-filter-select" aria-label="Sort evidence" name="sort">${options(['newest','published','title'], filters.sort)}</select>
                        <button class="sigma-btn-secondary" type="submit">Filter</button></form>`);
                    box.querySelector('[data-cm-evidence-filters]').addEventListener('submit', event => {
                        event.preventDefault();
                        Object.assign(filters, Object.fromEntries(new FormData(event.currentTarget)));
                        v.page = 1;
                        section();
                    });
                    if (binaryEvidence.length) {
                        box.insertAdjacentHTML('afterbegin', '<button type="button" class="sigma-btn-secondary" data-evidence-diagram>Create Binary Lab evidence diagram</button>');
                        box.querySelector('[data-evidence-diagram]').addEventListener('click', event => diagram(event.currentTarget));
                    }
                    if (!all.length) return;
                    window.renderPager($('cm-pager'), { page: v.page, pageSize: v.size, total: all.length, noun: 'records', onGo: page => { v.page = page; draw(); } });
                    $('cm-size').value = String(v.size);
                    $('cm-size').onchange = event => { v.size = Number(event.target.value); v.page = 1; draw(); };
                };
                v.page = Math.max(1, Math.min(v.page, Math.ceil(all.length / v.size)));
                draw();
            });
        },
        visualizations(box, c) {
            loadSection(box, 'visualizations', () => window.MantisStudio.api.list('', c.id), ({ items }) => {
                box.innerHTML = `${heading('Visualizations', 'Linked documents can be read by all analysts. Only their owner can change them.', act('Link Visualization', 'link', 'link-viz', '', 'primary'))}<div id="ti-linked-visualizations">${items.length ? `<div class="hd-table-wrap" tabindex="0" role="region" aria-label="Scrollable investigation records"><table class="hd-table cm-table"><thead><tr><th>Title</th><th>Type</th><th>Last modified</th><th>Owner</th><th>Actions</th></tr></thead><tbody>${items.map(d => `<tr><td><button type="button" class="ti-linkbtn cm-name" data-act="open-viz" data-id="${d.id}">${esc(d.title)}</button></td><td>${esc(TOOLS[d.tool_type] || d.tool_type)}</td><td class="cm-nowrap">${when(d.updated_at)}</td><td>${esc(d.owner_id)}</td>
                    <td><div class="sgm-row-actions">${button('Open', 'open_in_new', `data-act="open-viz" data-id="${d.id}"`).replace('class="', 'class="hd-small ')}${d.can_edit ? menuHtml(item('Unlink from Case', 'link_off', 'unlink-viz', `data-id="${d.id}" data-value="${esc(d.title)}"`, 'danger')) : ''}</div></td></tr>`).join('')}</tbody></table></div>` : stateHtml('empty', 'No visualizations linked', 'Link one of your saved documents, or link it from its Workspace in Visualization Tools.')}</div>`;
            });
        },
        activity(box) {
            const v = state.views.activity, kinds = { indicators: 'Indicators', samples: 'Samples', evidence: 'Evidence', visualizations: 'Visualizations', relations: 'Related cases', status: 'Status changes', notes: 'Notes', ttps: 'Techniques', case: 'All case changes' };
            box.innerHTML = `${heading('Activity', 'Recorded changes, newest first. Changes from before a feature existed are not shown.')}<div class="tgm-toolbar cm-plain" id="cm-toolbar">${select('kind', 'Activity type', 'All activity', Object.keys(kinds), v.kind, k => kinds[k])}<label class="cm-inline">From <input type="date" class="hd-input" data-field="from" value="${esc(v.from)}"></label><label class="cm-inline">To <input type="date" class="hd-input" data-field="to" value="${esc(v.to)}"></label>${button('Clear Filters', 'close', 'id="cm-clear" data-act="clear" hidden')}</div><div id="cm-list"></div>${pagerHtml}`;
            loadActivity();
        },
    };
    const loadActivity = () => { const v = state.views.activity; clearButton(); return loadList({ name: 'activity', path: `/cases/${state.caseId}/activity`, noun: 'entries', reload: loadActivity, params: [['kind', v.kind], ['since', v.from], ['until', v.to]], filtered: hasFilters, none: 'No activity matches', empty: () => stateHtml('empty', 'No activity recorded'), draw: d => `<ol class="cm-events cm-timeline sigma-panel">${d.items.map(entry).join('')}</ol>` }); };
    function bulkBar() {
        return '<div class="tgm-toolbar" data-cm-bulk hidden><span role="status" data-cm-selection></span>' +
            button('Bulk Actions', 'list', 'data-act="bulk-actions"') + button('Export Selected', 'download', 'data-act="bulk-export"') + '</div>';
    }
    const selectedIOCIds = () => [...pane.querySelectorAll('[data-cm-select]:checked')].map(input => Number(input.value));
    function bulkDialog() {
        const ids = selectedIOCIds();
        const caseId = state.page === 'case' ? state.caseId : null;
        const choices = caseId ? [['set_assessment','Set case assessment'], ['unlink_case','Unlink from this case']]
            : [['set_assessment','Set registry assessment'], ['add_tags','Add registry tags'], ['remove_tags','Remove registry tags'], ['link_case','Link to a case']];
        const expected = Object.fromEntries(ids.map(id => {
            const ioc = row(id);
            return [id, caseId ? { note: ioc.note, case_assessment: ioc.case_assessment, case_confidence: ioc.case_confidence }
                : { updated_at: ioc.updated_at, assessment: ioc.assessment, confidence: ioc.confidence, tags: ioc.tags }];
        }));
        let picker;
        const modal = formDialog({title: caseId ? 'Bulk Case Indicators' : 'Bulk IOC Registry',
            action: 'Apply', body: `<p>${number(ids.length)} selected indicator${ids.length === 1 ? '' : 's'}</p><label>Action<select name="operation" class="sigma-filter-select">
            ${choices.map(([value,label]) => `<option value="${value}">${label}</option>`).join('')}</select></label>
            <div data-ca-bulk-assessment><label>Assessment<select name="assessment" class="sigma-filter-select">${options(ASSESSMENTS, 'Unknown')}</select></label>
            <label>Confidence<select name="confidence" class="sigma-filter-select"><option value="">Default</option>${options(CONFIDENCE)}</select></label></div>
            <div data-ca-bulk-tags>${field('Tags separated by commas', 'tags')}</div><div data-ca-bulk-case></div>`,
            run: async value => {
                const action = value('operation');
                const target_case_id = action === 'link_case' ? picker?.value?.id : null;
                if (action === 'link_case' && !target_case_id) throw new Error('Select a destination case.');
                if (action === 'unlink_case' && !await confirmed('Unlink selected indicators', 'The indicators remain in the IOC Registry.', 'Unlink')) return;
                const result = await api(caseId ? `/cases/${caseId}/iocs/bulk` : '/iocs/bulk', 'POST',
                    {ioc_ids: ids, expected, action, assessment:value('assessment'), confidence:value('confidence'), tags:value('tags').split(',').map(v => v.trim()).filter(Boolean), target_case_id});
                return `${number(result.updated)} indicator${result.updated === 1 ? '' : 's'} updated`;
            }});
        const operations = modal.querySelector('[name=operation]');
        const target = modal.querySelector('[data-ca-bulk-case]');
        if (!caseId) picker = T.caseSelect(target);
        const show = () => {
            target.hidden = operations.value !== 'link_case';
            modal.querySelector('[data-ca-bulk-assessment]').hidden = operations.value !== 'set_assessment';
            modal.querySelector('[data-ca-bulk-tags]').hidden = !operations.value.endsWith('_tags');
        };
        operations.addEventListener('change', show);
        show();
    }
    const loadIndicators = () => { const v = state.views.indicators; clearButton(); return loadList({ name: 'indicators', path: `/cases/${state.caseId}/iocs`, noun: 'indicators', reload: loadIndicators, params: [['q', v.q], ['type', v.type], ['assessment', v.assessment]], filtered: hasFilters, none: 'No indicator matches',
        empty: () => stateHtml('empty', 'No indicators in this case', 'Add an indicator, paste a list, or link one from the IOC Registry.'),
        draw: d => { state.rows = d.items; return `${bulkBar()}<div class="hd-table-wrap" tabindex="0" role="region" aria-label="Scrollable investigation records"><table class="hd-table cm-table"><thead><tr><th><input type="checkbox" data-cm-select-all aria-label="Select visible indicators"></th><th>Indicator</th><th>Type</th><th>Assessment</th><th>Confidence</th><th>Context in this case</th><th>Actions</th></tr></thead><tbody>${d.items.map(i => `<tr><td><input type="checkbox" data-cm-select value="${i.id}" aria-label="Select indicator"></td><td><button type="button" class="ti-linkbtn hd-mono cm-value" title="${esc(i.value)}" data-act="ioc" data-id="${i.id}">${esc(i.value)}</button></td><td>${esc(TYPES[i.type] || i.type)}</td><td>${stateBadge(i.case_assessment || i.assessment)}${i.case_assessment && i.case_assessment !== i.assessment ? `<small class="hd-muted">Registry: ${esc(i.assessment)}</small>` : ''}</td><td>${esc(i.case_confidence || i.confidence)}</td><td><span class="cm-clamp">${i.note ? esc(i.note) : muted('None')}</span></td>
            <td><div class="sgm-row-actions">${menuHtml(item('View Global Details', 'visibility', 'ioc', `data-id="${i.id}"`) + item('Edit Case Context', 'edit_note', 'edit-note', `data-id="${i.id}"`) + item('Edit Shared Metadata', 'edit', 'edit-ioc', `data-id="${i.id}"`) + item('Copy Indicator', 'content_copy', 'copy', `data-value="${esc(i.value)}"`) + (searchKind(i.type) ? item('Open in IOC Search', 'search', 'search-ioc', `data-id="${i.id}"`) : '') + item('Replace Indicator', 'swap_horiz', 'replace-ioc', `data-id="${i.id}"`) + item('Unlink from Case', 'link_off', 'unlink-ioc', `data-id="${i.id}"`, 'danger'))}</div></td></tr>`).join('')}</tbody></table></div>`; } }); };

    // ---- Notes ----
    const markdown = source => window.MantisUtils.markdown(source, { breaks: true, images: true });
    const FORMATS = { bold: ['format_bold', 'Bold', '**', '**', 'bold text'], italic: ['format_italic', 'Italic', '*', '*', 'italic text'], heading: ['title', 'Heading', '## ', '', 'Heading'], list: ['format_list_bulleted', 'List', '- ', '', 'item'], quote: ['format_quote', 'Quote', '> ', '', 'quoted text'], link: ['link', 'Link', '[', '](https://example.com)', 'link text'], code: ['code', 'Code block', '```\n', '\n```', 'code'], table: ['table_view', 'Table', '| Column | Column |\n| --- | --- |\n| ', ' | value |', 'value'], strike: ['strikethrough_s', 'Strikethrough', '~~', '~~', 'text'], rule: ['horizontal_rule', 'Rule', '\n---\n', '', ''] };
    function notes() {
        const box = $('cm-notes'), c = state.case, draft = state.drafts[c.id];
        if (!box) return;
        if (!state.editing) {
            box.innerHTML = `<div class="ti-panel-head"><h4>Analyst Notes</h4>${act(c.notes ? 'Edit Notes' : 'Write Notes', 'edit', 'edit-notes')}</div>${c.notes ? '<div class="mantis-md cm-notes" data-preview></div>' : '<p class="hd-muted">No notes yet. Record findings, hypotheses and open questions here. Notes support Markdown and Mermaid diagrams.</p>'}`;
            return renderMarkdown(box.querySelector('[data-preview]'), c.notes);
        }
        box.innerHTML = `<div class="ti-panel-head"><h4>Analyst Notes</h4><span class="hd-muted">${draft ? 'Unsaved draft' : ''}</span></div><div class="hd-action-row cm-tools"><div>${Object.entries(FORMATS).map(([key, [glyph, label]]) => `<button type="button" class="sgm-icon-btn" title="${label}" aria-label="${label}" data-format="${key}">${icon(glyph)}</button>`).join('')}</div>
            <div class="mantis-tabs ti-switch" role="group" aria-label="Editor view">${[['write', 'Write'], ['split', 'Split'], ['preview', 'Preview']].map(([mode, label]) => `<button type="button" class="${mode === state.notesMode ? 'active' : ''}" aria-pressed="${mode === state.notesMode}" data-act="notes-mode" data-id="${mode}">${label}</button>`).join('')}</div></div>
            <div class="cm-editor is-${state.notesMode}"><textarea id="cm-notes-text" class="hd-input dark-scroll" maxlength="100000" spellcheck="false" aria-label="Analyst notes in Markdown">${esc(draft?.text ?? c.notes)}</textarea><div class="mantis-md dark-scroll" data-preview></div></div><p class="hd-alert error cm-error" role="alert" hidden></p>
            <div class="hd-action-row cm-foot"><span class="hd-muted">Images from other websites are not loaded.</span><div class="hd-pane-actions">${act('Cancel', '', 'cancel-notes')}${act('Save Notes', '', 'save-notes', '', 'primary')}</div></div>`;
        renderMarkdown(box.querySelector('[data-preview]'), $('cm-notes-text').value);
    }
    function noteChanged() {
        const text = $('cm-notes-text').value, c = state.case;
        state.drafts[c.id] = { text, base: state.drafts[c.id]?.base ?? c.notes };
        $('cm-notes').querySelector('.ti-panel-head .hd-muted').textContent = 'Unsaved draft';
        clearTimeout(state.timer);
        state.timer = setTimeout(() => { const preview = $('cm-notes')?.querySelector('[data-preview]'); if (preview && $('cm-notes-text')) renderMarkdown(preview, $('cm-notes-text').value); }, 200);
    }
    let mermaidLoader, sequence = 0;
    const loadMermaid = () => window.mermaid ? Promise.resolve(true) : mermaidLoader ||= new Promise(resolve => {
        const script = Object.assign(document.createElement('script'), { src: '/vendor/mermaid.min.js', onload: () => resolve(true), onerror: () => { mermaidLoader = null; resolve(false); } });
        document.head.appendChild(script);
    });
    // Diagram text that could make the browser load something from another website stays code.
    const LOADS = /\bimg\s*:|url\s*\(|@import|<\s*\/?\s*[a-z!]|themeCSS|!\[|\\|https?:|src\s*=/i;
    async function renderMarkdown(box, source) {
        if (!box) return;
        box.innerHTML = markdown(source);
        if (window.hljs) box.querySelectorAll('pre code:not(.language-mermaid)').forEach(block => { try { window.hljs.highlightElement(block); } catch { /* plain text is still readable */ } });
        const diagrams = [...box.querySelectorAll('pre code.language-mermaid')].filter(block => !LOADS.test(block.textContent.replace(/<br\s*\/?>|-->|<-->|<--|<\||<<[\w ]+>>/gi, '')));
        if (!diagrams.length || !await loadMermaid()) return;
        const mine = ++sequence;
        window.mermaid.initialize({ startOnLoad: false, theme: box.dataset.theme || 'dark', securityLevel: 'strict' });
        for (const [i, block] of diagrams.entries()) {
            if (!block.isConnected) return;
            const id = `cm-mermaid-${mine}-${i}`;
            try { const { svg } = await window.mermaid.render(id, block.textContent); if (block.isConnected) block.closest('pre').outerHTML = `<div class="cm-diagram">${svg}</div>`; } catch { document.getElementById(`d${id}`)?.remove(); /* an invalid diagram stays code */ }
        }
    }

    // ---- IOC Registry ----
    function registryPage() {
        const v = state.views.iocs;
        state.more ||= !!(v.linked || v.from || v.to);
        frame({ title: 'IOC Registry', description: 'Manage shared indicators, assessments, provenance and investigation associations.', actions: act('Import', 'upload', 'import') + labelMenu('Export', 'download', item('Export CSV', 'table_view', 'export', 'data-id="csv"') + item('Export JSON', 'data_object', 'export', 'data-id="json"') + item('Export STIX 2.1', 'data_object', 'export', 'data-id="stix"') + item('Export Defanged CSV', 'table_view', 'export', 'data-id="csv" data-defang="true"')) + act('New Indicator', 'add', 'new-ioc', '', 'primary'),
            body: `<div class="sigma-stats-grid ti-kpis ri-kpis" id="cm-stats" style="--ri-cards:5"></div><div class="tgm-toolbar" id="cm-toolbar">${search(v.q, 'Search indicator or description')}${select('type', 'Type', 'All types', Object.keys(TYPES), v.type, t => TYPES[t])}${select('assessment', 'Assessment', 'All assessments', ASSESSMENTS, v.assessment)}${select('confidence', 'Confidence', 'Any confidence', CONFIDENCE, v.confidence)}<div id="cm-tags"></div>${select('sort', 'Sort by', '', ['updated', 'created', 'value', 'cases'], v.sort, k => ({ updated: 'Last updated', created: 'Newest first', value: 'Indicator', cases: 'Most cases' })[k])}${button('More Filters', 'tune', `data-act="more" aria-expanded="${state.more}"`)}${button('Clear Filters', 'close', 'id="cm-clear" data-act="clear" hidden')}</div>
                <div class="tgm-toolbar cm-more" id="cm-more" ${state.more ? '' : 'hidden'}><div id="cm-linked"></div><label class="cm-inline">Seen from <input type="date" class="hd-input" data-field="from" value="${esc(v.from)}"></label><label class="cm-inline">to <input type="date" class="hd-input" data-field="to" value="${esc(v.to)}"></label></div><div id="cm-list"></div>${pagerHtml}` });
        T.caseSelect($('cm-linked'), { placeholder: 'Linked to case', value: v.linked, onChange: c => { if (v.linked?.id === c?.id) return; v.linked = c; v.page = 1; loadRegistry(); } });
        registryStats();
        loadRegistry();
    }
    async function registryStats() {
        const box = $('cm-stats'), v = state.views.iocs, GLYPHS = { Malicious: 'dangerous', Suspicious: 'warning', Unknown: 'help', Benign: 'verified_user' };
        const draw = s => { box.innerHTML = card('Total Indicators', 'fingerprint', s ? number(s.total) : LOADING, 'In the shared registry', `data-act="assessment" data-id="" aria-pressed="${!v.assessment}"`) + Object.keys(GLYPHS).map(name => card(name, GLYPHS[name], s ? number(s.assessments[name]) : LOADING, s ? `${window.MantisUtils.shareText(s.assessments[name], s.total)} of the registry` : '', `data-act="assessment" data-id="${name}" aria-pressed="${v.assessment === name}"`)).join(''); };
        draw(state.iocStats);
        try {
            state.iocStats = await api('/iocs/stats');
            if (!box.isConnected) return;
            draw(state.iocStats);
            tagFilter('iocs', state.iocStats.tags);
        } catch { if (box.isConnected) { state.iocStats = null; box.innerHTML = `<p class="hd-alert error" style="grid-column:1/-1">${icon('error')} <span>The registry statistics could not be loaded.</span></p>`; } }
    }
    const registryParams = () => { const v = state.views.iocs; return [['q', v.q], ['type', v.type], ['assessment', v.assessment], ['confidence', v.confidence], ['case_id', v.linked?.id || ''], ['seen_from', v.from], ['seen_to', v.to], ...v.tags.map(t => ['tag', t])]; };
    const loadRegistry = () => { clearButton(); return loadList({ name: 'iocs', path: '/iocs', noun: 'indicators', reload: loadRegistry, params: registryParams(), filtered: hasFilters, none: 'No indicator matches',
        empty: () => stateHtml('empty', 'The registry is empty', 'Indicators that you add to a case are saved here and shared by all cases.', act('New Indicator', 'add', 'new-ioc', '', 'primary')),
        draw: d => { state.rows = d.items; return `${bulkBar()}<div class="hd-table-wrap" tabindex="0" role="region" aria-label="Scrollable investigation records"><table class="hd-table cm-table"><thead><tr><th><input type="checkbox" data-cm-select-all aria-label="Select visible indicators"></th><th>Indicator</th><th>Type</th><th>Assessment</th><th>Confidence</th><th class="hd-num">Linked cases</th><th>Tags</th><th>Last updated</th><th>Actions</th></tr></thead><tbody>${d.items.map(i => `<tr data-row="ioc" data-id="${i.id}"><td><input type="checkbox" data-cm-select value="${i.id}" aria-label="Select indicator"></td><td><button type="button" class="ti-linkbtn hd-mono cm-value" title="${esc(i.value)}" data-act="ioc" data-id="${i.id}">${esc(i.value)}</button></td><td>${esc(TYPES[i.type] || i.type)}</td><td>${stateBadge(i.assessment)}</td><td>${esc(i.confidence)}</td><td class="hd-num">${number(i.case_count)}</td><td>${chips(i.tags, 2)}</td><td class="cm-nowrap">${when(i.updated_at)}</td>
            <td><div class="sgm-row-actions">${menuHtml(item('View Details', 'visibility', 'ioc', `data-id="${i.id}"`) + item('Copy Indicator', 'content_copy', 'copy', `data-value="${esc(i.value)}"`) + item('Edit Metadata', 'edit', 'edit-ioc', `data-id="${i.id}"`) + (searchKind(i.type) ? item('Open in IOC Search', 'search', 'search-ioc', `data-id="${i.id}"`) : '') + item('Link to Case', 'link', 'ioc-to-case', `data-id="${i.id}"`) + item('View Linked Cases', 'folder_open', 'ioc', `data-id="${i.id}" data-focus="cases"`) + (state.role === 'admin' ? item('Delete Indicator', 'delete', 'delete-ioc', `data-id="${i.id}"`, 'danger') : ''))}</div></td></tr>`).join('')}</tbody></table></div>`; } }); };

    async function openIndicator(id, focus) {
        const modal = openModal({ title: 'Indicator', body: stateHtml('loading', 'Loading indicator'), footer: '<span></span>' });
        modal.classList.add('mantis-modal-wide');
        modal.addEventListener('click', onClick);
        let i;
        try { i = await api(`/iocs/${id}`); } catch (error) { modal.querySelector('.mantis-modal-body').innerHTML = stateHtml('error', 'The indicator could not be loaded', error.message); return; }
        if (!modal.isConnected) return;
        state.rows = [...(state.rows || []).filter(r => r.id !== i.id), i];
        const part = (title, note, html, key = '') => `<section class="ri-section" ${key ? `data-part="${key}"` : ''}><h4>${esc(title)}</h4>${note ? `<p class="hd-muted ri-note">${esc(note)}</p>` : ''}${html}</section>`;
        const records = i.enrichments.map(row => { const r = row.record_json || {}, a = r.aggregated || {}, campaigns = [...new Set((r.curated_incidents || []).map(x => x.campaign).filter(Boolean))]; return `<div class="ti-row"><span class="ti-row-main cm-wrap"><strong>${esc(row.provider)}</strong><small>${esc([a.frameworks?.length && `Frameworks: ${a.frameworks.join(', ')}`, campaigns.length && `Campaigns: ${campaigns.join(', ')}`, r.lookup_outcome && `Lookup outcome: ${r.lookup_outcome}`, r.category || r.classification_label || r.primary_attack_type, row.observed_at && `Observed ${formatDate(row.observed_at)}`].filter(Boolean).join('. ') || 'Source observation saved')}</small></span><span class="ti-row-side hd-muted">Saved by ${esc(row.saved_by)}, ${when(row.saved_at)}</span></div>`; }).join('');
        modal.querySelector('h3').textContent = 'Indicator Details';
        modal.querySelector('.mantis-modal-body').innerHTML = `<p class="hd-mono cm-headline">${esc(i.value)}</p>${part('Shared metadata', 'The same for every case that uses this indicator.', facts([['Assessment', stateBadge(i.assessment)], ['Confidence', esc(i.confidence)], ['Type', esc(TYPES[i.type] || i.type)], ['Canonical value', i.normalized !== i.value ? `<span class="hd-mono">${esc(i.normalized)}</span>` : ''], ['Description', i.description ? `<span class="cm-text">${esc(i.description)}</span>` : muted('No description')], ['First seen', i.first_seen ? esc(formatDate(i.first_seen)) : muted('Not stated')], ['Last seen', i.last_seen ? esc(formatDate(i.last_seen)) : muted('Not stated')], ['Tags', chips(i.tags, 50)], ['Added', `${when(i.created_at)} by ${esc(i.added_by)}`], ['Updated', `${when(i.updated_at)} by ${esc(i.updated_by)}`]]))}
            ${part('References', '', i.references.length ? `<ul class="kb-list">${i.references.map(r => `<li>${safeUrl(r) ? `<a class="tgm-link" href="${esc(safeUrl(r))}" target="_blank" rel="noopener noreferrer">${esc(r)} ${icon('open_in_new')}</a>` : esc(r)}</li>`).join('')}</ul>` : '<p class="hd-muted">No reference is saved.</p>')}
            ${part(`Linked cases (${number(i.related_cases.length)})`, 'The context below each case belongs to that case only.', i.related_cases.map(c => `<div class="ti-row"><span class="ti-row-main cm-wrap"><strong><button type="button" class="ti-linkbtn" data-act="open-case" data-id="${c.id}" data-tab="indicators">${esc(c.name)}</button></strong><small>${c.note ? esc(c.note) : 'No context written'}</small></span><span class="ti-row-side">${stateBadge(c.status)}</span></div>`).join('') || '<p class="hd-muted">No case uses this indicator.</p>', 'cases')}
            ${records ? part('Saved intelligence records', 'Observations that a source published. They do not confirm malicious activity.', records) : ''}${part('Activity', '', i.activity.length ? `<ol class="cm-events">${i.activity.map(a => entry({ ...a, details: `${a.case_id ? `TI-${String(a.case_id).padStart(6, '0')}: ` : ''}${a.details}` })).join('')}</ol>` : '<p class="hd-muted">No change is recorded.</p>')}`;
        modal.querySelector('.sigma-modal-footer').innerHTML = `${act('Copy', 'content_copy', 'copy', `data-value="${esc(i.value)}"`)}${searchKind(i.type) ? act('Open in IOC Search', 'search', 'search-ioc', `data-id="${i.id}"`) : ''}${act('Link to Case', 'link', 'ioc-to-case', `data-id="${i.id}"`)}${['ip','url','domain','md5','sha1','sha256'].includes(i.type) ? act('Save Local Feed Matches', 'save', 'save-local-feeds', `data-id="${i.id}"`) : ''}${act('Edit Metadata', 'edit', 'edit-ioc', `data-id="${i.id}"`, 'primary')}`;
        if (focus) modal.querySelector(`[data-part="${focus}"]`)?.scrollIntoView({ block: 'start' });
    }

    // ---- Correlation with saved intelligence ----
    async function match(kind, save = false) {
        const box = $('cm-match'), id = state.caseId, name = kind === 'aof' ? 'AOF Intelligence' : 'NetAPI feeds';
        box.innerHTML = `<section class="sigma-panel cm-result"><p class="hd-muted">${icon('progress_activity', 'mantis-spin')} Comparing the indicators of this case with ${name}</p></section>`;
        const show = (tone, glyph, html) => { if (box.isConnected && state.caseId === id) box.innerHTML = `<section class="sigma-panel cm-result"><div class="hd-action-row"><h4>${esc(name)}</h4><button type="button" class="sgm-icon-btn" title="Close" aria-label="Close" data-act="close-match">${icon('close')}</button></div>${tone ? `<p class="hd-alert ${tone}">${icon(glyph)} <span>${html}</span></p>` : html}</section>`; };
        try {
            const r = await api(`/cases/${id}/${kind === 'aof' ? 'offensive-ai-intel' : `netapi?save=${save}`}`, 'POST', kind === 'aof' ? { save, add_tags: save, add_references: save } : undefined);
            const synced = kind === 'aof' ? r.synchronized_at : r.last_synchronized;
            if (r.disabled) return show('warn', 'info', 'This source is switched off, so nothing was compared.');
            if (!synced && !r.matches.length) return show('warn', 'info', `${esc(name)} has never been synchronized, so nothing could be compared. This is not a result of zero matches.`);
            const rows = kind === 'aof' ? [...r.matches.map(m => [m, 'Listed']), ...(r.historical_matches || []).map(m => [m, 'No longer listed'])].map(([m, status]) => {
                const names = [...new Set(m.records.flatMap(x => x.aggregated?.frameworks || []))], campaigns = [...new Set(m.records.flatMap(x => (x.curated_incidents || []).map(c => c.campaign)).filter(Boolean))], context = m.records.flatMap(x => (x.curated_incidents || []).map(c => c.incident_context)).find(Boolean);
                return [m.indicator, status, [names.length && `Frameworks: ${names.join(', ')}`, campaigns.length && `Campaigns: ${campaigns.join(', ')}`, context && (context.length > 280 ? `${context.slice(0, 280)}...` : context)].filter(Boolean).join('. ') || 'Source observation saved'];
            }) : r.matches.map(m => [m.value, m.status === 'matched' ? 'Listed' : 'No longer listed', [m.primary_attack_type || m.classification_label || m.threat_type, m.matched_domain && m.matched_domain !== m.value && `matched ${m.matched_domain}`, m.cves?.length && m.cves.join(', '), m.first_seen && `first seen ${formatDate(m.first_seen)}`, m.last_seen && `last seen ${formatDate(m.last_seen)}`].filter(Boolean).join(', ')]);
            const failed = r.failed_feeds?.length ? `<p class="hd-alert warn">${icon('warning')} <span>The last synchronization failed for ${esc(r.failed_feeds.join(', '))}. Saved data was compared.</span></p>` : '';
            show('', '', `${failed}<p class="hd-muted">${plural(r.checked, 'indicator')} compared with data synchronized ${synced ? esc(formatDate(synced)) : 'at an unknown time'}. ${rows.length ? `${plural(rows.length, 'match', 'matches')}. A match is an observation of the source. It does not confirm malicious activity, and no assessment was changed.` : 'No match.'}</p>
                ${rows.length ? `<div class="hd-table-wrap"><table class="hd-table"><thead><tr><th>Indicator</th><th>Status</th><th>Context from the source</th></tr></thead><tbody>${rows.slice(0, 100).map(([value, status, text]) => `<tr><td><span class="hd-mono cm-break">${esc(value)}</span></td><td>${badge('neutral', status)}</td><td class="cm-wrap">${esc(text)}</td></tr>`).join('')}</tbody></table></div>${rows.length > 100 ? `<p class="hd-muted">${number(rows.length - 100)} more matches are not shown.</p>` : ''}` : ''}
                <div class="hd-action-row"><small class="hd-muted">${esc(r.attribution || r.provider || name)}</small>${kind === 'aof' && r.matches.length ? r.saved ? `<span class="hd-muted">${icon('check')} Saved to the matching indicators</span>` : act('Save Records, Tags and References', 'save', 'save-aof') : kind === 'netapi' && r.matches.length && !save ? act('Save Source Observations', 'save', 'save-netapi') : ''}</div>`);
            if (save) loadIndicators();
        } catch (error) { show('error', 'error', `The comparison failed, so matches are unknown. ${esc(error.message)}`); }
    }

    // ---- Small dialogs of the workspace ----
    function formDialog({ title, body, action, glyph = '', run }) {
        const modal = openModal({ title, body: `<form class="cm-form" novalidate>${body}<p class="hd-alert error cm-error" role="alert" hidden></p></form>`, footer: `${button('Cancel', '', 'data-modal-close')}${button(action, glyph, 'data-save', 'primary')}` });
        const save = modal.querySelector('[data-save]'), form = modal.querySelector('form');
        form.addEventListener('submit', event => { event.preventDefault(); save.click(); });
        save.addEventListener('click', () => submit(modal, save, async () => { const text = await run(name => form.elements[name].value.trim(), modal); if (text === undefined) return; modal.mantisClose(true); if (text) toast(text); refresh(); }));
        return modal;
    }
    const field = (label, name, value = '', { hint = '', rows = 0, attrs = '' } = {}) => `<label class="cm-field"><span class="cm-label">${esc(label)}${hint ? ` <small>${esc(hint)}</small>` : ''}</span>${rows ? `<textarea class="hd-input" name="${name}" rows="${rows}" ${attrs}>${esc(value)}</textarea>` : `<input type="text" class="hd-input" name="${name}" value="${esc(value)}" autocomplete="off" ${attrs}>`}</label>`;
    function techniqueDialog(old = null) {
        const c = state.case;
        let picker;
        const modal = formDialog({ title: old ? 'Change Technique' : 'Add Technique', action: old ? 'Save' : 'Add', body: `${old ? `<p class="hd-muted">Replaces <span class="hd-mono">${esc(old)}</span>.</p>` : ''}<div class="cm-field"><span class="cm-label">Technique</span><div data-select></div></div><p class="hd-muted">Search by ID or name. Sub-techniques such as T1059.001 are supported.</p>`,
            run: async () => {
                const id = picker.value?.id || picker.input.value.trim().toUpperCase();
                if (!id) throw new Error('Select a technique.');
                if (c.ttps.includes(id)) throw new Error(`${id} is already mapped to this case.`);
                await api(`/cases/${c.id}`, 'PATCH', { ttps: old ? c.ttps.map(t => t === old ? id : t) : [...c.ttps, id], expected: { ttps: c.ttps } });
                return old ? 'Technique changed' : 'Technique added';
            } });
        picker = T.searchSelect(modal.querySelector('[data-select]'), { placeholder: 'T1059 or PowerShell', label: 'Search techniques', empty: 'No technique matches. A valid ID can still be entered.', text: t => `${t.id} ${t.name}`, row: t => `<span class="cm-option"><strong>${esc(t.name)}</strong><small><span class="hd-mono">${esc(t.id)}</span> <span class="cm-cap">${esc(t.tactics.join(', '))}</span></small></span>`, find: q => api(`/techniques?q=${encodeURIComponent(q)}`) });
        picker.input.focus();
    }
    function evidenceDialog(e = null, ttp = '') {
        const c = state.case;
        let ttps;
        const modal = formDialog({ title: e ? 'Edit Evidence' : 'Add Evidence', action: e ? 'Save Changes' : 'Add Evidence', body: `${field('Title', 'title', e?.title, { attrs: 'maxlength="500" autofocus' })}${e ? '' : `<div class="cm-pair"><label class="cm-field"><span class="cm-label">Type</span><select class="sigma-filter-select" name="kind">${options(['reference', 'observation'], 'reference', k => ({ reference: 'External reference', observation: 'Own observation' })[k])}</select></label>${field('Source', 'source', '', { hint: 'Who published or observed it', attrs: 'maxlength="200"' })}</div>${field('Web address', 'url', '', { hint: 'Optional. MANTIS does not open it.', attrs: 'maxlength="2048"' })}<label class="cm-field"><span class="cm-label">Published <small>Optional</small></span><input type="date" class="hd-input" name="published_at"></label>`}
            ${field('Analyst context', 'note', e?.note, { rows: 4, hint: 'What it shows for this case', attrs: 'maxlength="5000"' })}<div class="cm-field"><span class="cm-label">Supported techniques <small>ATT&CK IDs</small></span><div data-ttps></div></div><label class="hd-check"><input type="checkbox" name="verified" ${e?.verified ? 'checked' : ''}> An analyst verified this</label>`,
            run: async value => {
                const body = { title: value('title'), note: value('note'), verified: modal.querySelector('[name="verified"]').checked, ttps: ttps.value };
                if (e) { await api(`/cases/${c.id}/evidence/${e.id}`, 'PATCH', { ...body, expected: { title: e.title, note: e.note, ttps: e.ttps, verified: e.verified } }); return 'Evidence saved'; }
                if (!body.title && !value('url')) throw new Error('Enter a title or a web address.');
                const result = await api('/add', 'POST', { case_id: c.id, evidence: [{ ...body, kind: value('kind'), source: value('source'), url: value('url'), published_at: value('published_at') }] });
                return result.added.evidence ? 'Evidence added' : 'This evidence is already in the case';
            } });
        ttps = T.tagInput(modal.querySelector('[data-ttps]'), e?.ttps || (ttp ? [ttp] : []), c.ttps);
        modal.querySelector('[data-ttps] input').placeholder = 'Type an ID and press Enter';
    }
    /** The provider name of a commercial record, or the source as it was saved. */
    const sourceName = e => window.EnterpriseIntel?.name(e.source) || e.source;
    /** What was saved with the evidence. The assessment of a commercial record is readable only for the account that added it. */
    function savedContext(e) {
        const { _restrictions: licensed, ...saved } = e.snapshot;
        if (saved.redacted) return '<section class="ri-section"><h4>Assessment of the provider</h4><p class="hd-muted ri-note">Saved, but readable only for the account that added it. Look the record up with your own access.</p></section>';
        if (licensed) return `<section class="ri-section"><h4>Assessment of the provider</h4><p class="hd-muted ri-note">Words and scores of ${esc(sourceName(e))} at the time of retrieval. Readable only for your account, and not part of reports or exports.</p>${facts((saved.assessment || []).map(a => [a.label, esc(a.value)]))}</section>`;
        return Object.keys(saved).length ? `<section class="ri-section"><h4>Context saved when it was added</h4><p class="hd-muted ri-note">Later changes at the source do not change this copy.</p>${facts(Object.entries(saved).map(([k, v]) => [k.replace(/_/g, ' ').replace(/^./, x => x.toUpperCase()), /\n/.test(v) ? `<pre class="ri-note-text wrap">${esc(v)}</pre>` : esc(Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : v)]))}</section>` : '';
    }
    function evidenceDetails(id) {
        const e = state.evidence.find(x => x.id === Number(id));
        if (!e) return;
        const modal = openModal({ title: e.title, tag: e.verified ? badge('valid', 'Verified') : badge('neutral', 'Reported'), body: `<section class="ri-section"><h4>Source</h4><p class="hd-muted ri-note">${e.verified ? 'An analyst verified this record.' : 'This is what the source reports. No analyst verified it yet.'}</p>${facts([['Type', esc(EVIDENCE[e.kind] || e.kind)], ['Source', esc(sourceName(e))], ['Record ID', e.record_id !== e.url && e.record_id !== e.title ? `<span class="hd-mono">${esc(e.record_id)}</span>` : ''], ['Reference', safeUrl(e.url) ? `<a class="tgm-link" href="${esc(safeUrl(e.url))}" target="_blank" rel="noopener noreferrer">${esc(e.url)} ${icon('open_in_new')}</a>` : ''], ['Published', e.published_at ? esc(formatDate(e.published_at)) : ''], ['Collected', e.collected_at ? esc(formatDate(e.collected_at)) : ''], ['Added to case', `${when(e.created_at)} by ${esc(e.added_by)}`]])}</section>
            ${e.origin?.text ? `<p class="hd-alert">${icon('info')} <span>${esc(e.origin.text)}</span></p>` : ''}${savedContext(e)}
            <section class="ri-section"><h4>Analyst context</h4>${e.note ? `<p class="cm-text">${esc(e.note)}</p>` : '<p class="hd-muted">None written.</p>'}${e.ttps.length ? facts([['Supports', e.ttps.map(t => `<span class="mantis-chip hd-mono">${esc(t)}</span>`).join(' ')]]) : ''}</section>`, footer: `${/^aem:/.test(e.record_id) && (!e.origin || e.origin.state === 'available') ? act('Open in Exposure Management', 'security', 'open-aem') : ''}${act('Edit', 'edit', 'edit-evidence', `data-id="${e.id}"`)}` });
        modal.addEventListener('click', event => { if (event.target.closest('[data-act="open-aem"]')) { modal.mantisClose(true); window.openAemRecord?.(e.record_id); } else onClick(event); });
    }
    function sampleDetails(s) {
        const r = s.repository, modal = openModal({ title: s.filename || 'Sample', body: `<section class="ri-section">${facts([['SHA-256', `<span class="hd-mono">${esc(s.sha256)}</span>`], ['SHA-1', s.sha1 ? `<span class="hd-mono">${esc(s.sha1)}</span>` : ''], ['MD5', s.md5 ? `<span class="hd-mono">${esc(s.md5)}</span>` : ''], ['File type', esc(r?.file_type || s.metadata.file_type || 'Unknown')], ['Size', s.size ? `${esc(formatBytes(s.size))} (${number(s.size)} bytes)` : ''], ['Malware family', esc(r?.malware_family || s.metadata.malware_family || '')], ['Threat actor', esc(r?.threat_actor || '')], ['Source', esc(SOURCES[s.source] || s.source)], ['Linked', `${when(s.created_at)} by ${esc(s.added_by)}`]])}</section>
            ${(s.metadata.analyses || []).map(a => `<section class="ri-section"><h4>Malware Analysis job</h4>${facts([['Job', `<span class="hd-mono">${esc(a.job_id)}</span>`], ['Status', esc(a.status || 'Unknown')], ['Analyzed', a.analyzed_at ? esc(formatDate(a.analyzed_at)) : ''], ['Engine', esc(a.engine || '')], ['Linked', a.linked_at ? `${when(a.linked_at)} by ${esc(a.linked_by)}` : ''], ['Context', esc(a.note || '')]])}</section>`).join('')}` });
        modal.classList.add('mantis-modal-wide');
    }
    async function mwdbDialog() {
        const config = await api('/mwdb/config');
        if (!config.configured) { toast('Connect MWDB first.', 'info'); return configureMwdb(); }
        const modal = formDialog({ title: 'Link Sample from MWDB', action: 'Link', glyph: 'link', body: `${field('SHA-256', 'sha256', '', { attrs: 'maxlength="64" class="hd-input hd-mono" autofocus' })}${button('Look Up', 'search', 'data-look')}<div data-found aria-live="polite"></div>`, run: async value => { await api(`/cases/${state.caseId}/mwdb/${encodeURIComponent(value('sha256'))}`, 'POST'); return 'Sample linked'; } });
        modal.querySelector('[data-look]').addEventListener('click', event => submit(modal, event.currentTarget, async () => {
            const { metadata: m } = await api(`/mwdb/search/${encodeURIComponent(modal.querySelector('[name="sha256"]').value.trim())}`);
            modal.querySelector('[data-found]').innerHTML = facts([['Filename', esc(m.file_name || '')], ['File type', esc(m.file_type || '')], ['Size', m.file_size ? esc(formatBytes(m.file_size)) : '']]);
        }));
    }
    async function configureMwdb() {
        try {
            const config = await api('/mwdb/config');
            formDialog({ title: 'MWDB Connection', action: 'Save', body: field('MWDB address', 'url', config.url, { hint: 'HTTPS', attrs: 'autofocus' }) + `<label class="cm-field"><span class="cm-label">API key <small>${config.configured ? 'Leave empty to keep the saved key' : ''}</small></span><input type="password" class="hd-input" name="api_key" autocomplete="new-password"></label>`, run: async value => { await api('/mwdb/config', 'PUT', { url: value('url'), api_key: value('api_key') }); return 'MWDB connection saved'; } });
        } catch (error) { toast(error.message, 'error'); }
    }
    async function linkVisualization() {
        const { items } = await window.MantisStudio.api.list(), c = state.case, own = items.filter(d => d.case_id !== c.id && d.can_edit);
        let picker;
        const modal = formDialog({ title: 'Link Visualization', action: 'Link', glyph: 'link', body: `<div class="cm-field"><span class="cm-label">Saved document</span><div data-select></div></div><p class="hd-muted">All analysts can read a linked document. A document belongs to one case, so linking one that another case uses moves it here.</p>`, run: async () => {
            if (!picker.value) throw new Error('Select a document.');
            await window.MantisStudio.api.update(picker.value.id, { case_id: c.id });
            return 'Visualization linked';
        } });
        picker = T.searchSelect(modal.querySelector('[data-select]'), { placeholder: 'Search your documents', label: 'Search visualizations', empty: own.length ? 'No document matches.' : 'You have no other saved document. Create one in Visualization Tools.', text: d => d.title, row: d => `<span class="cm-option"><strong>${esc(d.title)}</strong><small>${esc(TOOLS[d.tool_type] || d.tool_type)}, ${esc(formatDate(d.updated_at))}${d.case_id ? `, now in TI-${String(d.case_id).padStart(6, '0')}` : ''}</small></span>`, find: async q => { const found = own.filter(d => d.title.toLowerCase().includes(q.toLowerCase())); return { items: found.slice(0, 20), total: found.length }; } });
        picker.input.focus();
    }
    async function download(path, name) {
        const response = await fetch(`/api/ti${path}`, { credentials: 'same-origin' });
        if (!response.ok) throw new Error((await response.json().catch(() => ({}))).detail || 'The file could not be downloaded.');
        const link = Object.assign(document.createElement('a'), { href: URL.createObjectURL(await response.blob()), download: name });
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 30000);
        const omitted = Number(response.headers.get('X-MANTIS-Omitted') || 0);
        if (omitted) window.showNotification?.(`${omitted} ${omitted === 1 ? 'entry has' : 'entries have'} no STIX form and ${omitted === 1 ? 'is' : 'are'} not in this file. CSV and JSON hold all of them.`, 'warning');
    }

    // ---- Navigation and events ----
    const PAGES = { cases: casesPage, iocs: registryPage, case: casePage };
    const refresh = () => pane.style.display === 'none' ? null : PAGES[state.page]();
    const reload = () => ({ cases: loadCases, iocs: loadRegistry, indicators: loadIndicators, activity: loadActivity })[listName()]?.();
    /** Called when Case Manager is opened from the sidebar. After a page reload the last view is shown again. */
    function open(page = 'cases') {
        if (state.restoring) return;
        let last = null;
        if (!state.started) try { last = JSON.parse(sessionStorage.getItem('mantis-case')); } catch { /* start with the list */ }
        state.started = true;
        if (last?.page === 'case' && last.caseId) return openCase(last.caseId, TABS[last.tab] ? last.tab : 'overview');
        state.page = last?.page === 'iocs' ? 'iocs' : page;
        state.caseId = null;
        refresh();
    }
    const row = id => (state.rows || []).find(r => r.id === Number(id));
    const loadCase = id => state.page === 'case' && state.case?.id === Number(id) ? state.case : api(`/cases/${id}/overview`);
    const ACTIONS = {
        page: d => { state.page = d.id; state.caseId = null; refresh(); }, retry: () => refresh(), tab: d => { state.tab = d.id; section(); pane.querySelector('.cm-tabs').scrollIntoView({ block: 'nearest' }); },
        'open-case': d => { document.querySelector('.mantis-modal')?.mantisClose(true); return openCase(d.id, d.tab); }, 'new-case': () => caseDialog(), 'edit-case': async d => caseDialog(await loadCase(d.id)), 'change-status': async d => statusDialog(await loadCase(d.id)), 'delete-case': d => deleteCase(d.id),
        copy: async d => toast(await copyText(d.value) ? 'Copied' : 'The text could not be copied', 'info'),
        status: d => { Object.assign(state.views.cases, { status: d.id, page: 1 }); casesPage(); }, assessment: d => { Object.assign(state.views.iocs, { assessment: d.id, page: 1 }); registryPage(); },
        clear: () => { const name = listName(), v = state.views[name]; state.views[name] = { ...Object.fromEntries(Object.entries(v).map(([k, x]) => [k, Array.isArray(x) ? [] : k === 'linked' ? null : ''])), page: 1, size: v.size, sort: v.sort }; state.more = false; state.page === 'case' ? section() : refresh(); },
        more: (d, el) => { state.more = !state.more; $('cm-more').hidden = !state.more; el.setAttribute('aria-expanded', String(state.more)); },
        'bulk-actions': () => bulkDialog(),
        'bulk-export': () => {
            const ids = selectedIOCIds();
            const one = state.page === 'case';
            const params = new URLSearchParams([['format', 'csv'], ...ids.map(id => ['selected', id])]);
            return download(one ? `/cases/${state.caseId}/iocs/export?${params}` : `/iocs/export?${params}`, 'selected-indicators.csv');
        },
        report: () => window.CaseReport.open(info()),
        'edit-notes': () => { state.editing = true; notes(); $('cm-notes-text').focus(); },
        'cancel-notes': async () => { const c = state.case, d = state.drafts[c.id]; if (d && d.text !== c.notes && !await confirmed('Discard draft', 'Discard the unsaved changes to the notes?', 'Discard', true)) return; delete state.drafts[c.id]; state.editing = false; notes(); await casePage(); },
        'notes-mode': d => { state.notesMode = d.id; notes(); },
        'save-notes': (d, el) => submit($('cm-notes'), el, async () => { const c = state.case, text = $('cm-notes-text').value; await api(`/cases/${c.id}`, 'PATCH', { notes: text, expected: { notes: state.drafts[c.id]?.base ?? c.notes } }); delete state.drafts[c.id]; state.editing = false; toast('Notes saved'); await casePage(); }),
        'link-case': () => { const c = state.case; let picker; const modal = formDialog({ title: 'Link Related Case', action: 'Link', glyph: 'link', body: `<div class="cm-field"><span class="cm-label">Case</span><div data-select></div></div>${field('Relationship', 'reason', '', { hint: 'Why the cases are related', attrs: 'maxlength="500"' })}`, run: async value => { if (!picker.value) throw new Error('Select a case.'); await api(`/cases/${c.id}/relations`, 'POST', { related_id: picker.value.id, reason: value('reason') }); return 'Case linked'; } }); picker = T.caseSelect(modal.querySelector('[data-select]'), { exclude: c.id }); picker.input.focus(); },
        'link-suggestion': async d => {
            if (!await confirmed('Link related case', `Link based on ${d.reason}? Overlap supplies investigative context.`, 'Link')) return;
            await api(`/cases/${state.caseId}/relations`, 'POST', {related_id:Number(d.id),reason:d.reason});
            refresh();
        },
        'open-entity': d => window.KnowledgeBase.openEntity(d.key),
        'unlink-entity': async d => {
            if (!await confirmed('Remove intelligence link', 'Remove the reference from this case?', 'Remove')) return;
            await api(`/cases/${state.caseId}/entities/${d.id}`, 'DELETE'); refresh();
        },
        'link-entity': () => {
            const caseId = state.caseId;
            let picker;
            const modal = formDialog({title:'Link Intelligence Record', action:'Link',
                body:`<label>Directory<select name="kind" class="sigma-filter-select"><option value="threat_actor">Threat Actors</option>
                    <option value="malware_tool">Malware & Tools</option></select></label><div data-entity-picker></div>${field('Rationale','note')}`,
                run: async value => {
                    if (!picker.value) throw new Error('Select an intelligence record.');
                    await api(`/cases/${caseId}/entities`, 'POST', {entity_kind:value('kind'), entity_id:picker.value.key,
                        entity_name:picker.value.name, note:value('note')});
                    return 'Intelligence record linked';
                }});
            const select = modal.querySelector('[name=kind]'), box = modal.querySelector('[data-entity-picker]');
            const bindPicker = () => {
                box.replaceChildren();
                const section = select.value === 'threat_actor' ? 'threat-actor' : 'malware-tools';
                picker = T.searchSelect(box, {placeholder:'Search source records', label:'Intelligence record', text:r=>r.name,
                    row:r=>`<strong>${esc(r.name)}</strong><small>${esc(r.source_label)}</small>`, find:async q=>{
                        if (!q.trim()) return {items:[],total:0};
                        const response = await fetch(`/api/knowledge/${section}?q=${encodeURIComponent(q)}&limit=20`);
                        if (!response.ok) throw new Error('Intelligence search failed.');
                        const result = await response.json();
                        const items = result.results.filter(r => r.may_share_evidence);
                        return {items,total:items.length};
                    }});
            };
            select.addEventListener('change', bindPicker);
            bindPicker();
        },
        'unlink-case': async d => { if (!await confirmed('Unlink case', 'Remove the relationship? Both cases stay as they are.', 'Unlink')) return; await api(`/cases/${state.caseId}/relations/${d.id}`, 'DELETE'); refresh(); },
        'save-local-feeds': async d => {
            const result = await api(`/iocs/${d.id}/local-feed-observations`, 'POST');
            toast(`${result.eligible} permitted feed matches processed. ${result.withheld} withheld.`);
            await openIndicator(d.id);
        },
        'new-ioc': () => T.editIndicator({ onSaved: refresh }), 'add-ioc': () => T.editIndicator({ caseInfo: info(), onSaved: refresh }), 'link-ioc': () => T.linkIndicator({ caseInfo: info(), onSaved: refresh }), 'ioc-to-case': d => T.linkIndicator({ ioc: row(d.id), onSaved: refresh }),
        import: () => T.importIndicators({ caseInfo: state.page === 'case' ? info() : null, onDone: refresh }), ioc: d => openIndicator(d.id, d.focus), 'edit-ioc': async d => T.editIndicator({ ioc: await api(`/iocs/${d.id}`), onSaved: refresh }), 'replace-ioc': d => T.editIndicator({ caseInfo: info(), replace: row(d.id), onSaved: refresh }), 'search-ioc': d => openSearch(row(d.id)),
        'edit-note': d => { const i = row(d.id); formDialog({ title: 'Context in This Case', action: 'Save', body: `<p class="hd-mono cm-break">${esc(i.value)}</p>${field('Context', 'note', i.note, { rows: 5, hint: 'Not shared with other cases', attrs: 'maxlength="5000" autofocus' })}<label class="cm-field"><span class="cm-label">Case assessment</span><select class="sigma-filter-select" name="assessment"><option value="">Use registry default</option>${options(ASSESSMENTS, i.case_assessment)}</select></label><label class="cm-field"><span class="cm-label">Case confidence</span><select class="sigma-filter-select" name="confidence"><option value="">Use registry default</option>${options(CONFIDENCE, i.case_confidence)}</select></label>`, run: async value => { await api(`/cases/${state.caseId}/iocs/${i.id}/note`, 'PUT', { note: value('note'), expected: i.note, case_assessment: value('assessment'), case_confidence: value('confidence') }); return 'Context saved'; } }); },
        'visualize-case': d => visualizeCase(d.id),
        'unlink-ioc': async d => { if (!await confirmed('Unlink indicator', `Remove ${row(d.id).value} from this case? It stays in the IOC Registry. Its context in this case is kept in the activity history.`, 'Unlink')) return; await api(`/cases/${state.caseId}/iocs/${d.id}`, 'DELETE'); toast('Indicator unlinked'); refresh(); },
        'delete-ioc': async d => { const i = row(d.id); if (!await confirmed('Delete indicator', `Permanently delete ${i.value} from the registry?${i.case_count ? ` ${plural(i.case_count, 'case')} will lose it.` : ''}`, 'Delete Indicator', true)) return; await api(`/iocs/${d.id}`, 'DELETE'); toast('Indicator deleted'); state.stats = null; refresh(); },
        'match-aof': () => match('aof'), 'match-netapi': () => match('netapi'), 'save-aof': () => match('aof', true), 'save-netapi': () => match('netapi', true), 'close-match': () => { $('cm-match').innerHTML = ''; },
        export: d => { const one = state.page === 'case'; return download(one ? `/cases/${state.caseId}/iocs/export?format=${d.id}&defang=${d.defang || 'false'}` : `/iocs/export?${new URLSearchParams([...registryParams(), ['format', d.id], ['defang', d.defang]].filter(p => p[1]))}`, `${one ? state.case.case_id : 'ioc-registry'}-indicators.${d.id === 'stix' ? 'stix.json' : d.id}`); },
        sample: d => sampleDetails(state.samples[d.id]), 'open-analysis': d => { goTo('binary-lab'); window.openBinaryLabJob?.(d.id, Number(d.index || 0), { label: 'Back to Case', go: () => goTo('ti-cases') }); }, 'upload-sample': () => $('cm-sample-file').click(), 'link-mwdb': mwdbDialog,
        'link-sample': () => formDialog({ title: 'Link Sample from Repository', action: 'Link', glyph: 'link', body: field('SHA-256', 'sha256', '', { hint: 'Of a sample in the Malware Repository', attrs: 'maxlength="64" autofocus' }), run: async value => { await api(`/cases/${state.caseId}/samples/${encodeURIComponent(value('sha256').toLowerCase())}`, 'POST'); return 'Sample linked'; } }),
        'unlink-sample': async d => { const s = state.samples[d.id]; if (!await confirmed('Unlink sample', 'Remove this sample from the case? The file and its analyses stay where they are.', 'Unlink')) return; await api(`/cases/${state.caseId}/samples/${s.source}/${s.sha256}`, 'DELETE'); toast('Sample unlinked'); refresh(); },
        'download-sample': async d => { const s = state.samples[d.id]; await download(`/cases/${state.caseId}/${s.source === 'mwdb' ? 'mwdb' : 'samples'}/${s.sha256}/download`, `${s.sha256}.zip`); toast('Protected ZIP downloaded. Its password is "infected".', 'info'); },
        'add-ttp': () => techniqueDialog(), 'edit-ttp': d => techniqueDialog(d.id), 'remove-ttp': async d => { const c = state.case; if (!await confirmed('Remove technique', `Remove ${d.id} from this case? Evidence that names it stays.`, 'Remove')) return; await api(`/cases/${c.id}`, 'PATCH', { ttps: c.ttps.filter(t => t !== d.id), expected: { ttps: c.ttps } }); refresh(); },
        'add-evidence': d => evidenceDialog(null, d.ttp), evidence: d => evidenceDetails(d.id), 'edit-evidence': d => evidenceDialog(state.evidence.find(e => e.id === Number(d.id))),
        'remove-evidence': async d => { if (!await confirmed('Remove evidence', 'Remove this record from the case? The source record is not changed. The activity history keeps the title and context.', 'Remove', true)) return; await api(`/cases/${state.caseId}/evidence/${d.id}`, 'DELETE'); refresh(); },
        'remove-reference': async d => { const c = state.case; if (!await confirmed('Remove reference', 'Remove this reference from the case?', 'Remove', true)) return; await api(`/cases/${c.id}`, 'PATCH', { references: c.references.filter(r => r !== d.value), expected: { references: c.references } }); refresh(); },
        'link-viz': linkVisualization, 'open-viz': d => window.MantisStudio.openDocumentInStudio(Number(d.id)), 'unlink-viz': async d => { if (!await confirmed('Unlink visualization', `Unlink "${d.value}" from this case? The document is not deleted. Only its owner can read it afterwards.`, 'Unlink')) return; await window.MantisStudio.api.update(d.id, { clear_case: true }); toast('Visualization unlinked'); refresh(); },
    };
    async function onClick(event) {
        const format = event.target.closest('[data-format]');
        if (format) {
            const box = $('cm-notes-text'), [, , before, after, example] = FORMATS[format.dataset.format], start = box.selectionStart, value = box.value.slice(start, box.selectionEnd) || example;
            box.setRangeText(before + value + after, start, box.selectionEnd, 'end');
            box.setSelectionRange(start + before.length, start + before.length + value.length);
            box.focus();
            return noteChanged();
        }
        const el = event.target.closest('[data-act]'), line = event.target.closest('[data-row]');
        if (!el && (!line || event.target.closest('a, button, input, summary, .hd-menu') || String(getSelection()))) return;
        const name = el ? el.dataset.act : { case: 'open-case', ioc: 'ioc', evidence: 'evidence' }[line.dataset.row];
        try { await ACTIONS[name]((el || line).dataset, el); } catch (error) { toast(error.message, 'error'); }
    }
    pane.addEventListener('click', onClick);
    pane.addEventListener('input', event => {
        if (event.target.id === 'cm-notes-text') return noteChanged();
        if (event.target.dataset.field !== 'q') return;
        const name = listName(), v = state.views[name];
        clearTimeout(state.timer);
        state.timer = setTimeout(() => { if (listName() !== name) return; v.q = event.target.value.trim(); v.page = 1; reload(); }, 300);
    });
    pane.addEventListener('change', async event => {
        if (event.target.matches('[data-cm-select], [data-cm-select-all]')) {
            const inputs = [...pane.querySelectorAll('[data-cm-select]')];
            if (event.target.matches('[data-cm-select-all]')) inputs.forEach(input => { input.checked = event.target.checked; });
            const count = selectedIOCIds().length, bar = pane.querySelector('[data-cm-bulk]'), all = pane.querySelector('[data-cm-select-all]');
            all.checked = count === inputs.length;
            all.indeterminate = count > 0 && count < inputs.length;
            bar.hidden = count === 0;
            bar.querySelector('[data-cm-selection]').textContent = `${count} selected`;
            return;
        }
        const name = event.target.dataset.field;
        if (event.target.id === 'cm-sample-file' && event.target.files[0]) {
            const body = new FormData(), control = pane.querySelector('[data-act="upload-sample"]');
            body.append('file', event.target.files[0]);
            await submit(pane, control, async () => { await api(`/cases/${state.caseId}/samples`, 'POST', body); toast('Sample uploaded and linked'); refresh(); });
            event.target.value = '';
        } else if (name && name !== 'q') {
            const v = state.views[listName()];
            v[name] = event.target.value; v.page = 1;
            if (name === 'status') pane.querySelectorAll('#cm-stats [data-act="status"]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.id === v.status)));
            if (name === 'assessment') pane.querySelectorAll('#cm-stats [data-act="assessment"]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.id === v.assessment)));
            reload();
        }
    });
    pane.addEventListener('scroll', event => {  // the preview follows the text
        const text = event.target, preview = text.id === 'cm-notes-text' && text.nextElementSibling;
        if (preview) preview.scrollTop = text.scrollTop / Math.max(1, text.scrollHeight - text.clientHeight) * (preview.scrollHeight - preview.clientHeight);
    }, true);
    pane.addEventListener('keydown', event => {
        if (event.key !== 'Tab' || event.shiftKey || event.target.id !== 'cm-notes-text') return;
        event.preventDefault();
        event.target.setRangeText('    ', event.target.selectionStart, event.target.selectionEnd, 'end');
        noteChanged();
    });
    window.addEventListener('beforeunload', event => { if (Object.values(state.drafts).length) event.preventDefault(); });
    fetch('/api/auth/me').then(r => r.ok ? r.json() : null).then(data => { state.role = data?.user?.role || 'analyst'; if (state.started && state.role === 'admin') refresh(); }).catch(() => {});

    // ---- IOC Search ----
    async function lookupAndRender(wrapper, value, type) {
        if (!['ip', 'domain', 'url', 'hash', 'md5', 'sha1', 'sha256', 'email'].includes(type)) return;
        let found = null, error = '';
        try { found = (await api(`/iocs/lookup?${new URLSearchParams({ value, type })}`)).match; } catch (problem) { error = problem.message; }
        wrapper.querySelector('.cm-search-card')?.remove();
        if (!found && !error) return; // the results header has Add to Case
        const box = document.createElement('section');  // stays visible while the provider tabs switch cards
        box.className = 'sigma-panel cm-search-card';
        box.innerHTML = `<div class="hd-action-row"><h3>${icon('folder_managed')} Case Manager</h3><div class="hd-pane-actions">${found ? button('View Indicator', 'visibility', 'data-view') : ''}${button('Add to Case', 'add', 'data-add', 'primary')}</div></div>
            ${error ? `<p class="hd-muted">The registry could not be checked. ${esc(error)}</p>` : found ? `<p>${stateBadge(found.assessment)} ${esc(found.confidence)} confidence. ${esc(found.description || 'No shared description.')}</p>${found.related_cases.length ? `<div>${found.related_cases.slice(0, 5).map(c => `<div class="ti-row"><span class="ti-row-main"><strong><button type="button" class="ti-linkbtn" data-case="${c.id}">${esc(c.name)}</button></strong>${c.note ? `<small>${esc(c.note)}</small>` : ''}</span><span class="ti-row-side">${stateBadge(c.status)}</span></div>`).join('')}</div>${found.related_cases.length > 5 ? `<p class="hd-muted">${number(found.related_cases.length - 5)} more cases</p>` : ''}` : '<p class="hd-muted">In the registry, but not linked to a case.</p>'}` : '<p class="hd-muted">Not in the IOC Registry yet.</p>'}`;
        wrapper.querySelector(':scope > .result-entry-header').after(box);
        box.addEventListener('click', event => {
            const link = event.target.closest('[data-case]');
            if (link) openCase(link.dataset.case, 'indicators');
            else if (event.target.closest('[data-view]')) openIndicator(found.id);
            else if (event.target.closest('[data-add]')) T.addToCase({ items: [T.iocItem(value, found ? 'Already in the registry. Its assessment stays as it is.' : 'New indicator with the assessment Unknown')], open: 'indicators', onDone: () => lookupAndRender(wrapper, value, type) });
        });
    }
    document.getElementById('ti-mwdb-config')?.addEventListener('click', configureMwdb);
    window.tiCases = { open, openCase, openIndicator, renderMarkdown, lookupAndRender, configureMwdb, changed: id => { state.stats = null; if (state.page === 'case' && state.caseId === id && pane.style.display !== 'none') refresh(); } };
})();

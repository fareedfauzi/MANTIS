/**
 * Reverse Engineering Utilities: Binary Reversing, AI Workspace Exporter and IDA Database Enrichment.
 *
 * All three use the jobs of Malware Analysis and its form parts (window.BinaryLab.parts).
 * The panes stay in the page, so selected files, filters and the open function survive a change of tab.
 */
(function () {
    'use strict';

    const pane = document.getElementById('binary-reversing-pane');
    if (!pane) return;
    const { icon, stateHtml, menuHtml, formatDate, copyText } = window.MantisUtils;
    const L = window.BinaryLab.parts, { request, paint, button, copyButton, stateWord, alertHtml, option, section, count } = L;
    const $ = id => document.getElementById(id);
    const esc = value => escapeHtml(value == null ? '' : String(value));
    const toast = (text, tone) => showNotification(text, tone);
    const addr = fn => String(fn.address || fn.entry_point || '');
    const key = value => String(value || '').toLowerCase().replace(/^0x/, '');
    const goTo = tab => document.querySelector(`.nav-item[data-tab="${tab}"]`)?.click();
    const loading = text => stateHtml('loading', text);
    const LISTS = { functions: 'Functions', strings: 'Strings', imports: 'Imports' };
    const CODE = { source: 'Decompiled', assembly: 'Assembly', both: 'Side by side' };
    const ROWS = 50, NAMES = 1500;

    const fresh = () => ({
        util: 'reversing', view: 'history', jobs: null, ready: false, error: '', query: '', limit: ROWS,
        job: '', index: 0, data: null, failed: '', back: null, revision: 0,
        list: 'functions', filter: '', address: '', code: null, codeError: '', show: 'source', drafts: new Map(),
        engine: {}, starting: '',
    });
    let state = fresh(), poller = null, polling = false, listTicket = 0;

    // ---- The three forms. Extraction and export make the same local workspace. ----
    const FORMS = {
        extract: { prefix: 'br-new', util: 'reversing', start: 'Start Extraction', title: 'What you get' },
        export: { prefix: 'br-ws', util: 'workspace', start: 'Export Workspace', title: 'What you get', mode: 'workspace_export', recent: 'Recent exports', none: 'Exported workspaces appear here.' },
        enrich: { prefix: 'br-ida', util: 'ida-enrich', start: 'Enrich Database', title: 'What will run', mode: 'ida_enrichment', recent: 'Recent enrichments', none: 'Enriched databases appear here.' },
    };
    for (const [id, form] of Object.entries(FORMS)) {
        form.picker = L.samplePicker(form.prefix, { onChange: () => syncForm(id), ...(id === 'enrich' ? { hint: 'IDA databases (.i64, .idb), PE, ELF, Mach-O, or a ZIP of them' } : {}) });
    }
    const engineOf = id => id === 'enrich' ? (L.engineReady('ida') ? 'ida' : '') : L.engineReady(state.engine[id]) ? state.engine[id] : L.defaultEngine();
    const picked = name => !!$(`br-ida-${name}`)?.checked;

    function formHtml(id) {
        const form = FORMS[id], s = L.settings();
        const options = id !== 'enrich' ? section('Engine', '', `<div id="${form.prefix}-engines"></div>`)
            : section('Engine', '', '<div class="bl-ai-line" id="br-ida-engine"></div>') + section('AI provider', '', '<div class="bl-ai-line" id="br-ida-ai"></div>')
                + section('Names', '', `${option('br-ida-functions', 'Name functions with AI', 'Replaces names such as sub_401000.', true)}
                    <div class="bl-child">${option('br-ida-address', 'Keep the address in the name', 'For example parse_config_401000.', s.rename_functions_with_address)}</div>
                    ${option('br-ida-variables', 'Name variables with AI', 'Replaces names such as v4 in the decompiled code.', true)}
                    <div id="br-ida-cache-row">${option('br-ida-cache', 'Reuse names from earlier samples', 'Saves AI requests for functions that MANTIS already named.', s.use_rename_cache !== false)}</div>`);
        return `<div class="bl-new"><div class="bl-panel">${section('Samples', '', form.picker.html())}${options}</div>
            <aside class="bl-plan" aria-label="${form.title}"><h2>${form.title}</h2><div id="${form.prefix}-plan"></div>
                <button type="button" class="sigma-btn-primary bl-start" id="${form.prefix}-start" data-br="start" data-form="${id}">${icon('play_arrow')} <span>${form.start}</span></button></aside></div>
            ${form.mode ? `<section class="br-recent"><h2>${form.recent}</h2><div id="${form.prefix}-recent"></div></section>` : ''}`;
    }

    /** What a form will do, what leaves this computer, and what is missing. */
    function plan(id) {
        const { picker } = FORMS[id], engine = engineOf(id), { kinds, chosen } = picker, enrich = id === 'enrich';
        const managed = kinds.filter(kind => kind === 'dotnet').length, onlyManaged = managed > 0 && managed === kinds.length;
        const native = kinds.some(kind => ['native', 'ida', 'ghidra'].includes(kind));
        const setup = '<button type="button" class="bl-link" data-br="engine-settings">Set up an engine</button>', problems = [];
        const settings = { analyze_workspace: false, autonomous_investigation: false, threat_attribution_lookup: false, rename_functions: false, rename_variables: false, generate_workspace: true, dotnet_mode: 'decompile' };
        if (enrich) {
            const functions = picked('functions'), variables = picked('variables'), ai = L.aiState('bl-set');
            if (!engine) problems.push(['error', 'IDA Pro is not set up. Ghidra cannot write names into an IDA database.', '<button type="button" class="bl-link" data-br="engine-settings">Set up IDA Pro</button>']);
            if (!functions && !variables) problems.push(['error', 'Choose at least one kind of name.', '']);
            else if (!ai.ok) problems.push(['error', `The AI provider cannot be used: ${ai.note.toLowerCase()}.`, '<button type="button" class="bl-link" data-br="ai-settings">Set up AI</button>']);
            if (managed || kinds.includes('ghidra')) problems.push([managed + kinds.filter(kind => kind === 'ghidra').length === kinds.length ? 'error' : 'warn', '.NET files and Ghidra archives have no IDA database to enrich.', '']);
            const steps = ['Open the sample in IDA Pro and save the original database', functions && 'Name functions with AI', variables && 'Name variables with AI', 'Export the workspace'].filter(Boolean);
            return problemsOf({
                settings: { ...settings, workflow_mode: 'ida_enrichment', disassembler: 'ida', rename_functions: functions, rename_variables: variables, rename_functions_with_address: functions && picked('address'), use_rename_cache: picked('cache') },
                html: `<ol class="bl-plan-steps">${steps.map(text => `<li>${esc(text)}</li>`).join('')}</ol>
                    <h3>What you get</h3><ul class="bl-plan-leaves"><li>The original database, unchanged (<code>original</code>)</li><li>A copy with the new names (<code>analyzed</code>)</li><li>A workspace for Binary Reversing</li></ul>
                    <h3>Leaves this computer</h3>${functions || variables ? `<ul class="bl-plan-leaves"><li>${ai.local ? `Decompiled code, to your own AI server (${esc(ai.label)})` : `Decompiled code, to ${esc(ai.label || 'the AI provider')}`}</li></ul>` : '<p class="hd-muted">Nothing.</p>'}`,
            });
        }
        if (native && !managed && !engine) problems.push(['error', 'These samples need IDA Pro or Ghidra. Neither is set up.', setup]);
        else if (!engine && !onlyManaged) problems.push(['warn', 'Without IDA Pro or Ghidra, only .NET files can be used.', setup]);
        if (kinds.includes('ida') && engine === 'ghidra') problems.push(['warn', 'An IDA database needs IDA Pro.', '']);
        if (kinds.includes('ghidra') && engine && engine !== 'ghidra') problems.push(['warn', 'A Ghidra archive needs Ghidra.', L.engineReady('ghidra') ? '' : setup]);
        if (id === 'extract' && managed) problems.push(['warn', 'A .NET workspace has files, strings and imports, but no function list.', '']);
        const gives = [
            onlyManaged ? 'C# code and CIL' : engine === 'ghidra' ? 'Decompiled code of each function' : 'Decompiled code and assembly of each function',
            onlyManaged ? 'Lists of types, strings and imports' : 'Lists of functions, strings and imports',
            id === 'export' && '<code>AGENTS.md</code> with instructions for coding assistants such as Claude Code or Codex',
            !onlyManaged && engine && (engine === 'ghidra' ? 'The Ghidra project' : 'The IDA database'),
        ].filter(Boolean);
        return problemsOf({
            settings: { ...settings, ...(id === 'export' ? { workflow_mode: 'workspace_export' } : { use_mantis_ai: false }), disassembler: engine || L.settings().disassembler || 'ida' },
            html: `<ul class="bl-plan-leaves">${gives.map(text => `<li>${text}</li>`).join('')}</ul><h3>Leaves this computer</h3><p class="hd-muted">Nothing. No AI is used.</p>`,
        });
        function problemsOf(result) {
            if (picker.source === 'path' && /\.zip$/i.test(picker.path)) problems.push(['error', 'A ZIP archive must be uploaded. It is not opened from a path or the shared storage.', '']);
            if (L.settings().engine_available === false) problems.push(['error', 'The analysis engine of MANTIS is not installed.', '']);
            return { ...result, problems, blocked: !chosen || problems.some(p => p[0] === 'error') };
        }
    }

    function syncForm(id) {
        const form = FORMS[id], box = $(`${form.prefix}-plan`), start = $(`${form.prefix}-start`);
        if (!box) return;
        if (id === 'enrich') {
            const ai = L.aiState('bl-set'), ready = L.engineReady('ida');
            paint($('br-ida-engine'), `<strong>IDA Pro</strong>${ready ? L.readiness('ida') : stateWord('warn', 'Not set up')}<button type="button" class="bl-link" data-br="engine-settings">Engine Settings</button>`);
            paint($('br-ida-ai'), `<span>${ai.label ? `<strong>${esc(ai.label)}</strong>${ai.model ? ` <code>${esc(ai.model)}</code>` : ''}` : '<strong>No AI provider</strong>'}</span>${stateWord(ai.ok ? 'ok' : 'warn', ai.note)}<span class="hd-muted">${ai.inherited ? 'From MANTIS AI Settings' : 'From Malware Analysis'}</span><button type="button" class="bl-link" data-br="${ai.inherited ? 'ai-settings' : 'engine-settings'}">Change</button>`);
            $('br-ida-address').closest('.bl-child').hidden = !picked('functions');
            $('br-ida-cache-row').hidden = !picked('functions') && !picked('variables');
        } else paint($(`${form.prefix}-engines`), L.enginesHtml(`${form.prefix}-engine`, engineOf(id), 'Decompiler and assembly'));
        const p = plan(id), busy = state.starting === id;
        paint(box, `${form.picker.summary()}${p.html}${p.problems.map(([tone, text, action]) => alertHtml(tone, esc(text), action)).join('')}`);
        start.disabled = !!state.starting || p.blocked;
        start.title = !form.picker.chosen ? 'Add a sample first' : p.blocked ? 'Solve the problem above first' : '';
        start.querySelector('span:last-child').textContent = busy ? (form.picker.upload ? 'Uploading' : 'Starting') : form.start;
    }

    async function startForm(id) {
        const p = plan(id);
        if (p.blocked || state.starting) return;
        state.starting = id;
        syncForm(id);
        try {
            const job = await FORMS[id].picker.start(p.settings);
            state.jobs = [job, ...(state.jobs || []).filter(row => row.job_id !== job.job_id)];
            if (id === 'extract') openSample(job.job_id, 0);
            toast(`${{ extract: 'Extraction', export: 'Export', enrich: 'Enrichment' }[id]} started.`, 'success');
        } catch (error) { toast(error.message, 'error'); }
        state.starting = '';
        syncForm(id);
        renderRecent();
        refreshJobs();
    }

    // ---- Jobs that came from a form, with their files ----
    const jobMenu = (job, index, extra = '') => menuHtml(`${extra}<button type="button" data-br="job" data-job="${esc(job.job_id)}" data-index="${index}">${icon('memory')} Open in Malware Analysis</button>
        <button type="button" data-br="zip" data-job="${esc(job.job_id)}" ${L.isActive(job) ? 'disabled title="Available when the job has ended"' : ''}>${icon('folder_zip')} Download ${L.jobMore(job) ? 'whole job' : 'files'} as ZIP</button>
        ${L.isAdmin() ? `<button type="button" class="danger" data-br="delete" data-job="${esc(job.job_id)}" ${L.isActive(job) ? 'disabled title="Stop the job first"' : ''}>${icon('delete')} Delete job</button>` : ''}`);
    const problemText = job => (job.samples || []).find(s => s.status === 'failed')?.message || '';

    function renderRecent() {
        for (const form of Object.values(FORMS)) {
            const box = form.mode && $(`${form.prefix}-recent`);
            if (!box) continue;
            if (!state.jobs) { paint(box, state.error ? alertHtml('error', esc(state.error), button('Try Again', '', 'none', { data: 'data-br="refresh"' })) : loading('Loading jobs')); continue; }
            const jobs = byDate(state.jobs.filter(job => job.settings?.workflow_mode === form.mode)).slice(0, 10);
            const running = jobs.filter(L.isActive), done = jobs.filter(job => !L.isActive(job));
            if (!box.querySelector('[data-done]')) { box.blHtml = null; box.innerHTML = '<div data-running></div><div data-done></div>'; }
            const live = box.firstElementChild, ids = running.map(job => job.job_id).join();
            if (live.dataset.ids !== ids) {
                live.dataset.ids = ids;
                live.innerHTML = running.map(job => `<article class="bl-panel br-live"><div class="br-live-head"><strong>${esc(names(job))}</strong>${button('Stop', 'stop', 'none', { data: `data-br="stop" data-job="${esc(job.job_id)}"` })}</div><div data-live="${esc(job.job_id)}"></div></article>`).join('');
            }
            running.forEach(job => {
                const at = Math.max(0, job.samples.findIndex(s => s.status === 'running'));
                L.renderProgress(job, live.querySelector(`[data-live="${job.job_id}"]`), at);
                live.querySelector(`[data-job="${job.job_id}"]`).disabled = job.status === 'cancelling';
            });
            paint(box.lastElementChild, done.length ? `<div class="hd-table-wrap"><table class="hd-table br-table"><thead><tr><th>Sample</th><th>Engine</th><th>Date</th><th>Status</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>${done.map(job => {
                const good = job.samples.findIndex(L.hasWorkspace), why = problemText(job);
                return `<tr><td><strong class="br-name">${esc(names(job))}</strong>${result(job)}</td><td>${esc(L.engineName(job, job.samples.length === 1 ? job.samples[0] : null))}</td><td class="bl-nowrap"><time title="${esc(formatDate(L.jobDate(job)))}">${esc(L.shortDate(L.jobDate(job)))}</time></td>
                    <td>${L.statusHtml(job)}${why ? `<small>${esc(why)}</small>` : ''}</td>
                    <td><span class="br-row-actions">${good >= 0 ? button('Open Files', 'folder_open', 'none', { data: `data-br="files" data-job="${esc(job.job_id)}" data-index="${good}"` }) : button('Show Log', '', 'none', { data: `data-br="log" data-job="${esc(job.job_id)}"` })}
                        ${jobMenu(job, Math.max(0, good), good >= 0 ? `<button type="button" data-br="open" data-job="${esc(job.job_id)}" data-index="${good}">${icon('code')} Open in Binary Reversing</button>` : '')}</span></td></tr>`;
            }).join('')}</tbody></table></div>` : running.length ? '' : `<p class="hd-muted">${form.none}</p>`);
        }
    }
    const byDate = jobs => [...jobs].sort((a, b) => L.jobDate(b).localeCompare(L.jobDate(a)));
    const names = job => `${L.jobName(job)}${L.jobMore(job) ? ` and ${count(L.jobMore(job), 'more sample')}` : ''}`;
    /** What the job states about new names. Missing values are not shown as zero. */
    function result(job) {
        if (job.settings?.workflow_mode !== 'ida_enrichment') return '';
        const sum = (field, ...keys) => job.samples.reduce((all, s) => { const x = s.result?.[field], n = x && keys.map(k => x[k]).find(v => v != null); return n == null ? all : (all || 0) + Number(n); }, null);
        const functions = sum('function_rename', 'renamed'), variables = sum('variable_rename', 'variables_renamed', 'renamed');
        const text = [functions != null && `${count(functions, 'function')} named`, variables != null && `${count(variables, 'variable')} named`].filter(Boolean).join(', ');
        return text ? `<small>${text}</small>` : '';
    }

    // ---- Page ----
    function shell() {
        pane.innerHTML = `<div class="bl-shell br-shell">
            <header class="page-header"><div class="page-header-main">
                <div class="page-header-title-row"><span class="material-symbols-outlined page-header-icon" data-nav-icon-tab="binary-reversing" aria-hidden="true">code</span><h1 class="page-header-title">Reverse Engineering Utilities</h1></div>
                <p class="page-header-description">Read code by hand, export a workspace, or add names to an IDA database.</p>
            </div></header>
            <nav class="mantis-tabs br-util-tabs" role="tablist" aria-label="Reverse Engineering Utilities">
                <button type="button" role="tab" data-br-util="reversing">Binary Reversing</button>
                <button type="button" role="tab" data-br-util="workspace">AI Workspace Exporter</button>
                <button type="button" role="tab" data-br-util="ida-enrich">IDA Database Enrichment</button>
            </nav>
            <div data-br-pane="reversing"><div data-br-view="history"></div><div data-br-view="new"></div><div data-br-view="sample"></div></div>
            <div data-br-pane="workspace"></div><div data-br-pane="ida-enrich"></div></div>`;
        viewOf('history').innerHTML = `<div class="bl-bar"><input type="search" class="hd-input" id="br-filter" placeholder="Filter by file, hash, engine or status" aria-label="Filter samples" autocomplete="off"><span class="hd-muted" id="br-count" role="status"></span><span class="bl-gap"></span>
            <button type="button" class="bl-icon-btn" data-br="refresh" title="Refresh" aria-label="Refresh samples">${icon('refresh')}</button><button type="button" class="sigma-btn-primary" data-br="new">${icon('add')} New Extraction</button></div><div id="br-history"></div>`;
        viewOf('new').innerHTML = `<div class="br-top">${button('All Samples', 'arrow_back', 'none', { data: 'data-br="home"' })}</div><div data-br-form="extract">${loading('Loading engines')}</div>`;
        paneOf('workspace').innerHTML = `<div data-br-form="export">${loading('Loading engines')}</div>`;
        paneOf('ida-enrich').innerHTML = `<div data-br-form="enrich">${loading('Loading engines')}</div>`;
        show();
    }
    const paneOf = id => pane.querySelector(`[data-br-pane="${id}"]`), viewOf = id => pane.querySelector(`[data-br-view="${id}"]`);

    function show(values = {}) {
        Object.assign(state, values);
        pane.querySelectorAll('[data-br-util]').forEach(el => { const on = el.dataset.brUtil === state.util; el.classList.toggle('active', on); el.setAttribute('aria-selected', String(on)); });
        pane.querySelectorAll('[data-br-pane]').forEach(el => { el.hidden = el.dataset.brPane !== state.util; });
        pane.querySelectorAll('[data-br-view]').forEach(el => { el.hidden = el.dataset.brView !== state.view; });
        if (state.view === 'history') renderHistory();
        renderRecent();
    }

    async function loadForms() {
        try { await L.readSettings(); } catch (error) {
            if (!state.ready) pane.querySelectorAll('[data-br-form]').forEach(el => { el.innerHTML = stateHtml('error', 'The engines could not be read', esc(error.message), button('Try Again', '', 'none', { data: 'data-br="forms"' })); });
            return;
        }
        if (!state.ready) {
            pane.querySelectorAll('[data-br-form]').forEach(el => { el.innerHTML = formHtml(el.dataset.brForm); FORMS[el.dataset.brForm].picker.mount(); });
            state.ready = true;
            window.DeploymentMode?.enhanceFeatureViews?.();
        }
        Object.keys(FORMS).forEach(syncForm);
        renderRecent();
    }

    // ---- Samples ----
    function renderHistory() {
        const box = $('br-history');
        if (!box) return;
        if (!state.jobs) return paint(box, state.error ? stateHtml('error', 'The samples could not be loaded', esc(state.error), button('Try Again', '', 'none', { data: 'data-br="refresh"' })) : loading('Loading samples'));
        const words = state.query.trim().toLowerCase();
        const all = byDate(state.jobs).flatMap(job => (job.samples || []).map((sample, index) => ({ job, sample, index, engine: L.engineName(job, sample), item: L.isActive(job) && !['complete', 'failed'].includes(sample.status) ? job : sample })));
        const rows = all.filter(r => !words || [r.sample.name, r.sample.sha256, r.engine, L.statusOf(r.item)[0], r.job.job_id].join(' ').toLowerCase().includes(words));
        $('br-count').textContent = all.length ? (words ? `${rows.length} of ${count(all.length, 'sample')}` : count(all.length, 'sample')) : '';
        paint(box, !all.length ? stateHtml('empty', 'No samples yet', 'Extract a binary to read its functions and code.', `<button type="button" class="sigma-btn-primary" data-br="new">New Extraction</button>`)
            : !rows.length ? stateHtml('empty', 'No sample matches the filter')
            : `<div class="hd-table-wrap"><table class="hd-table br-table br-samples"><thead><tr><th>Sample</th><th>SHA-256</th><th>Engine</th><th>Date</th><th>Status</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>${rows.slice(0, state.limit).map(({ job, sample, index, engine, item }) => {
                const ready = L.hasWorkspace(sample), on = L.isActive(job);
                return `<tr><td><button type="button" class="bl-link br-name" data-br="open" data-job="${esc(job.job_id)}" data-index="${index}">${esc(sample.name || 'Unnamed sample')}</button>${job.samples.length > 1 ? `<small>Sample ${index + 1} of ${job.samples.length} in one job</small>` : ''}</td>
                    <td class="hd-mono"><span title="${esc(sample.sha256)}">${esc((sample.sha256 || '').slice(0, 12))}${sample.sha256 ? '…' : ''}</span></td><td>${esc(engine)}</td>
                    <td class="bl-nowrap"><time title="${esc(formatDate(L.jobDate(job)))}">${esc(L.shortDate(L.jobDate(job)))}</time></td><td>${L.statusHtml(item)}</td>
                    <td><span class="br-row-actions">${button(ready ? 'Open' : on ? 'Progress' : 'Details', '', 'none', { data: `data-br="open" data-job="${esc(job.job_id)}" data-index="${index}"` })}
                        ${jobMenu(job, index, sample.sha256 ? `<button type="button" data-br="copy" data-value="${esc(sample.sha256)}" data-what="SHA-256">${icon('content_copy')} Copy SHA-256</button>` : '')}</span></td></tr>`;
            }).join('')}</tbody></table></div>${rows.length > state.limit ? `<p class="bl-center">${button(`Show ${Math.min(ROWS, rows.length - state.limit)} More`, '', 'none', { data: 'data-br="more"' })}</p>` : ''}`);
    }

    async function refreshJobs(ask = false) {
        const ticket = ++listTicket;
        try {
            const found = await request('/api/binary-lab/jobs?limit=100');
            if (ticket !== listTicket) return;
            const known = new Map((state.jobs || []).map(job => [job.job_id, job]));
            state.jobs = found.jobs || [];
            // The history has no events, and the steps of a running job are read from them.
            await Promise.all(state.jobs.map(async (job, at) => { if (L.isActive(job)) state.jobs[at] = await request(L.jobUrl(job.job_id)).catch(() => known.get(job.job_id) || job); }));
            // An older job that is open is not in the list.
            if (state.job && known.has(state.job) && !state.jobs.some(job => job.job_id === state.job)) state.jobs.push(known.get(state.job));
            state.error = '';
        } catch (error) {
            state.error = error.message;
            if (ask && state.jobs) toast(`The samples could not be loaded: ${error.message}`, 'error');
        }
        if (!pane.firstElementChild) return;
        if (state.view === 'history') renderHistory();
        renderRecent();
        if (state.view === 'sample' && !state.data) { if (L.hasWorkspace(sample()) && !state.loading) loadSample(); else renderWaiting(); }
    }

    // ---- One sample ----
    const current = () => (state.jobs || []).find(job => job.job_id === state.job);
    const sample = () => current()?.samples?.[state.index];
    const base = () => `/api/binary-reversing/jobs/${encodeURIComponent(state.job)}/samples/${state.index}`;
    const functionAt = address => state.data?.functions.find(fn => key(addr(fn)) === key(address));

    async function openSample(job, index, { address = '', back = null } = {}) {
        if (state.job !== job || state.index !== index || !state.data) Object.assign(state, { data: null, failed: '', address: '', code: null, filter: '', list: 'functions' });
        show({ util: 'reversing', view: 'sample', job, index, back });
        if (state.data) { renderSample(); openFirst(address); return; }
        await loadSample(address);
    }

    async function loadSample(address = '') {
        const revision = ++state.revision;
        state.loading = true;
        renderWaiting();
        try {
            if (!current()) { const job = await request(L.jobUrl(state.job)); if (revision !== state.revision) return; state.jobs = [...(state.jobs || []), job]; }
            if (L.isActive(current()) && !L.hasWorkspace(sample())) throw new Error('');
            const data = await request(base());
            if (revision !== state.revision) return;
            Object.assign(state, { data, failed: '' });
        } catch (error) { if (revision !== state.revision) return; state.failed = error.message; }
        state.loading = false;
        if (!state.data) return renderWaiting();
        renderSample();
        openFirst(address);
    }

    /** The asked function, else the one that was open, else the first. */
    function openFirst(address) {
        if (address && !functionAt(address)) toast(`The function ${address} is not in this workspace.`, 'warning');
        openFunction([address, state.address].find(value => value && functionAt(value)) || addr(state.data.functions[0] || {}));
    }

    function headHtml() {
        const job = current(), one = sample(), total = job?.samples?.length || 0, on = L.isActive(job);
        return `<div class="bl-head-row br-head"><div class="br-top">${state.back ? button(state.back.label, 'arrow_back', 'none', { data: 'data-br="back"' }) : ''}${button('All Samples', state.back ? '' : 'arrow_back', 'none', { data: 'data-br="home"' })}</div>
            <div class="bl-head-main"><h2>${esc(one?.name || 'Sample')}</h2><p class="bl-facts">${job ? `${L.statusHtml(one && !on ? one : job)}<span>${esc(L.engineName(job, one))}</span><time>${esc(formatDate(L.jobDate(job)))}</time>` : ''}${one?.sha256 ? `<span class="br-hash"><code title="${esc(one.sha256)}">${esc(one.sha256)}</code>${copyButton(one.sha256, 'SHA-256').replace('data-bl-act', 'data-br')}</span>` : ''}</p></div>
            <div class="bl-actions">${total > 1 ? `<select class="hd-input" id="br-sample" aria-label="Sample of this job">${job.samples.map((s, i) => `<option value="${i}" ${i === state.index ? 'selected' : ''}>${esc(s.name)}</option>`).join('')}</select>` : ''}
                ${on ? button(job.status === 'cancelling' ? 'Stopping' : 'Stop', 'stop', 'none', { data: `data-br="stop" data-job="${esc(job.job_id)}"`, off: job.status === 'cancelling' ? 'The current step ends first' : '' }) : ''}
                ${state.data && !on ? button('Add to Case', 'add', 'none', { data: 'data-br="case"' }) : ''}
                ${job ? jobMenu(job, state.index, state.data ? `<button type="button" data-br="files" data-job="${esc(job.job_id)}" data-index="${state.index}">${icon('folder_open')} Show all files</button>` : '') : ''}</div></div>`;
    }

    /** A sample without a workspace: it is loading, still running, or it failed. */
    function renderWaiting() {
        const box = viewOf('sample'), job = current(), one = sample();
        if (!box || state.view !== 'sample' || state.data) return;
        if (!box.querySelector('[data-wait]')) { box.innerHTML = '<div data-head></div><div class="bl-panel br-waiting"><div data-progress></div><div data-wait></div></div>'; }
        paint(box.querySelector('[data-head]'), headHtml());
        const running = job && L.isActive(job);
        L.renderProgress(running ? job : {}, box.querySelector('[data-progress]'), state.index);
        const files = button('Show Log', '', 'none', { data: `data-br="log" data-job="${esc(state.job)}"` });
        paint(box.querySelector('[data-wait]'), running ? '<p class="hd-muted">The code opens here when the workspace is ready. You can leave this page.</p>'
            : state.loading ? loading('Loading the workspace')
            : one?.status === 'failed' ? alertHtml('error', `<strong>The extraction of this sample failed.</strong> ${esc(one.message || 'No reason was recorded.')}`, files)
            : one?.status === 'cancelled' ? alertHtml('', '<strong>This job was stopped</strong> before a workspace existed.', files)
            : alertHtml('error', `<strong>There is no workspace to read.</strong> ${esc(state.failed)}`, `${button('Try Again', '', 'none', { data: 'data-br="reload"' })} ${files}`));
    }

    function renderSample() {
        const box = viewOf('sample'), data = state.data;
        box.innerHTML = `<div data-head></div><div class="br-work"><aside class="bl-panel br-side" aria-label="Contents of the workspace">
                <div class="br-side-top"><div class="mantis-tabs br-tabs" role="tablist" aria-label="Lists">${Object.entries(LISTS).map(([id, label]) => `<button type="button" role="tab" data-br="list" data-list="${id}">${label}</button>`).join('')}</div>
                <input class="hd-input" id="br-search" type="search" autocomplete="off"><span class="hd-muted" id="br-list-note" role="status"></span></div><div class="br-list dark-scroll" id="br-list"></div></aside>
            <section class="bl-panel br-main" id="br-main"></section></div>`;
        paint(box.querySelector('[data-head]'), headHtml());
        renderList();
        if (!data.functions.length) $('br-main').innerHTML = stateHtml('empty', 'No functions in this workspace', L.isDotnet(sample()) ? 'The code of a .NET file is in its files. Strings and imports are in the lists.' : 'The engine exported no function.', button('Show All Files', '', 'none', { data: `data-br="files" data-job="${esc(state.job)}" data-index="${state.index}"` }));
    }

    const textOf = row => row.text || row.value || row.string || '';
    const refLinks = refs => refs.length ? `<span class="br-refs">${refs.slice(0, 5).map(ref => functionLink(ref)).join('')}${refs.length > 5 ? `<small>+${refs.length - 5}</small>` : ''}</span>` : '';
    const functionLink = ref => { const fn = functionAt(ref); return fn ? `<button type="button" class="bl-link hd-mono" data-br="function" data-address="${esc(addr(fn))}" title="${esc(addr(fn))}">${esc(fn.name || ref)}</button>` : `<code title="This function was not exported">${esc(ref)}</code>`; };

    function renderList() {
        const box = $('br-list');
        if (!box) return;
        const all = state.data[state.list], words = state.filter.trim().toLowerCase(), name = LISTS[state.list].toLowerCase();
        const texts = { functions: fn => [fn.name, fn.original_name, addr(fn), fn.module, ...(fn.capabilities || [])], strings: row => [textOf(row), row.address], imports: row => [row.name || row.function, row.module || row.library] }[state.list];
        const rows = words ? all.filter(row => texts(row).join(' ').toLowerCase().includes(words)) : all;
        viewOf('sample').querySelectorAll('[data-list]').forEach(el => el.setAttribute('aria-selected', String(el.dataset.list === state.list)));
        const search = $('br-search');
        search.placeholder = `Filter ${name}`; search.setAttribute('aria-label', `Filter ${name}`);
        if (search.value !== state.filter) search.value = state.filter;
        $('br-list-note').textContent = words ? `${rows.length.toLocaleString()} of ${all.length.toLocaleString()}` : `${all.length.toLocaleString()} ${all.length === 1 ? name.slice(0, -1) : name}`;
        paint(box, rows.slice(0, NAMES).map(row => {
            if (state.list === 'functions') return `<button type="button" class="br-row" data-br="function" data-address="${esc(addr(row))}"><strong>${esc(row.name || addr(row))}</strong><small>${esc(addr(row))}${row.size ? `, ${Number(row.size).toLocaleString()} bytes` : ''}${row.capabilities?.length ? `, ${esc(row.capabilities.slice(0, 2).join(', ').replace(/_/g, ' '))}` : ''}</small></button>`;
            const strings = state.list === 'strings';
            return `<div class="br-row"><strong>${esc(strings ? textOf(row) : row.name || row.function || '')}</strong><small>${esc(strings ? row.address || '' : row.module || row.library || '')}</small>${refLinks((strings ? row.referenced_by : row.called_by) || [])}</div>`;
        }).join('') + (rows.length > NAMES ? `<p class="hd-muted bl-pad">The first ${NAMES.toLocaleString()} are listed. Use the filter.</p>` : '') || `<p class="hd-muted bl-pad">${words ? 'Nothing matches the filter.' : `The workspace has no ${name}.`}</p>`);
        markFunction();
    }
    function markFunction(scroll = false) {
        $('br-list')?.querySelectorAll('.br-row[data-address]').forEach(el => { const on = key(el.dataset.address) === key(state.address); el.toggleAttribute('aria-current', on); if (on && scroll) { const list = $('br-list'); if (el.offsetTop < list.scrollTop || el.offsetTop + el.offsetHeight > list.scrollTop + list.clientHeight) list.scrollTop = el.offsetTop - list.clientHeight / 3; } });
    }

    async function openFunction(address) {
        const fn = functionAt(address);
        if (!fn) return;
        Object.assign(state, { address: addr(fn), code: null, codeError: '' });
        markFunction(true);
        renderFunction();
        const revision = state.revision, wanted = state.address;
        try {
            const code = await request(`${base()}/functions/${encodeURIComponent(wanted)}`);
            if (revision !== state.revision || state.address !== wanted) return;
            state.code = code;
        } catch (error) { if (revision !== state.revision || state.address !== wanted) return; state.codeError = error.message; }
        renderCode();
    }

    const draftKey = address => `${state.job}|${state.index}|${key(address)}`;
    function renderFunction() {
        const fn = functionAt(state.address), box = $('br-main');
        if (!box || !fn) return;
        const note = state.data.notes[key(state.address)] || {}, draft = state.drafts.get(draftKey(state.address));
        const uses = (rows, field) => rows.filter(row => (row[field] || []).some(ref => key(ref) === key(state.address)));
        const strings = uses(state.data.strings, 'referenced_by'), imports = uses(state.data.imports, 'called_by');
        const calls = imports.length ? imports.map(row => row.name || row.function) : fn.imports_called || [];
        const row = (label, html) => `<dt>${label}</dt><dd>${html || '<span class="hd-muted">None exported</span>'}</dd>`;
        const links = refs => refs.length ? `<span class="br-refs">${refs.map(functionLink).join('')}</span>` : '';
        box.innerHTML = `<div class="br-fn"><div class="br-fn-name"><h3>${esc(fn.name || addr(fn))}</h3><p class="bl-facts"><span class="hd-mono">${esc(addr(fn))}</span>${copyButton(addr(fn), 'address').replace('data-bl-act', 'data-br')}${fn.original_name && fn.original_name !== fn.name ? `<span>Was <code>${esc(fn.original_name)}</code></span>` : ''}${fn.size ? `<span>${Number(fn.size).toLocaleString()} bytes</span>` : ''}</p></div>
                <div class="br-fn-tools"><div class="mantis-tabs br-code-tabs" role="group" aria-label="Code view">${Object.entries(CODE).map(([id, label]) => `<button type="button" data-br="show" data-show="${id}">${label}</button>`).join('')}</div>
                <button type="button" class="bl-icon-btn" data-br="copy-code" title="Copy the shown code" aria-label="Copy the shown code">${icon('content_copy')}</button></div></div>
            <div class="br-code" id="br-code"></div>
            <div class="br-details"><section><h4>References</h4><dl class="br-facts">${row('Called by', links(fn.callers || []))}${row('Calls', links(fn.callees || []))}${row('Imports', calls.length ? `<code>${calls.map(esc).join(', ')}</code>` : '')}${row('Strings', strings.length ? strings.slice(0, 20).map(s => `<code class="br-text">${esc(textOf(s))}</code>`).join('') : '')}</dl></section>
                <section><h4><label for="br-note">Notes</label></h4><textarea class="hd-input" id="br-note" placeholder="What the function does, the evidence, and open questions">${esc(draft ?? note.text ?? '')}</textarea>
                    <div class="br-note-foot">${button('Save Notes', '', 'none', { data: 'data-br="save-note" id="br-save-note"' })}<span class="hd-muted" id="br-note-state" role="status"></span></div></section></div>`;
        noteState();
        renderCode();
    }

    function noteState(text = '') {
        const field = $('br-note');
        if (!field) return;
        const note = state.data.notes[key(state.address)] || {}, changed = field.value !== (note.text || '');
        if (changed) state.drafts.set(draftKey(state.address), field.value); else state.drafts.delete(draftKey(state.address));
        $('br-save-note').disabled = !changed;
        $('br-note-state').textContent = text || (changed ? 'Not saved' : note.updated_by ? `Saved by ${note.updated_by}, ${formatDate(note.updated_at)}` : '');
    }

    function renderCode() {
        const box = $('br-code');
        if (!box) return;
        pane.querySelectorAll('[data-show]').forEach(el => el.setAttribute('aria-pressed', String(el.dataset.show === state.show)));
        box.classList.toggle('is-both', state.show === 'both');
        const parts = state.show === 'both' ? ['source', 'assembly'] : [state.show], none = { source: 'No decompiled code was exported for this function.', assembly: 'No assembly was exported for this function.' };
        box.innerHTML = state.codeError ? alertHtml('error', `The code could not be loaded. ${esc(state.codeError)}`, button('Try Again', '', 'none', { data: `data-br="function" data-address="${esc(state.address)}"` }))
            : !state.code ? loading('Loading the code')
            : parts.map(id => state.code[id] ? `<pre class="dark-scroll" tabindex="0" role="region" aria-label="${CODE[id]} code"><code class="language-${id === 'source' ? 'c' : 'x86asm'}">${esc(state.code[id])}</code></pre>` : `<p class="hd-muted br-no-code">${none[id]}</p>`).join('');
        if (window.hljs) box.querySelectorAll('pre code').forEach(el => window.hljs.highlightElement(el));
        const copy = pane.querySelector('[data-br="copy-code"]');
        if (copy) copy.disabled = !parts.some(id => state.code?.[id]);
    }

    // ---- Actions ----
    const jobOf = d => (state.jobs || []).find(job => job.job_id === d.job);
    const backHere = () => ({ label: 'Back to Utilities', go: () => goTo('binary-reversing') });
    const inLab = (d, tab) => { goTo('binary-lab'); window.openBinaryLabJob(d.job, Number(d.index || 0), backHere(), tab); };
    const actions = {
        new: () => { show({ view: 'new' }); },
        home: () => { state.revision += 1; state.loading = false; show({ view: 'history', back: null }); refreshJobs(); },
        back: () => { const back = state.back; state.back = null; if (state.data) paint(viewOf('sample').querySelector('[data-head]'), headHtml()); back?.go(); },
        refresh: (d, el) => L.whileBusy(el, () => refreshJobs(true)),
        forms: () => loadForms(),
        more: () => { state.limit += ROWS; renderHistory(); },
        start: d => startForm(d.form),
        open: d => openSample(d.job, Number(d.index)),
        reload: () => { state.failed = ''; loadSample(); },
        files: d => inLab(d, 'deliverables'),
        log: d => inLab({ index: d.job === state.job ? state.index : 0, ...d }, 'logs'),
        job: d => inLab(d, 'overview'),
        zip: d => L.download(`${API_BASE}${L.jobUrl(d.job, '/download')}`),
        copy: async d => { const ok = await copyText(d.value); toast(ok ? `Copied ${d.what}.` : `The ${d.what} could not be copied.`, ok ? 'success' : 'error'); },
        stop: async (d, el) => {
            if (!await window.mantisConfirm(L.stopQuestion)) return;
            await L.whileBusy(el, () => L.post(L.jobUrl(d.job, '/cancel')));
            refreshJobs();
        },
        delete: async d => {
            const job = jobOf(d);
            try { if (!job || !await L.deleteJob(job)) return; } catch (error) { return toast(error.message, 'error'); }
            state.jobs = state.jobs.filter(row => row !== job);
            if (state.job === d.job) { state.revision += 1; Object.assign(state, { job: '', data: null, back: null, view: 'history', loading: false }); }
            show();
            refreshJobs();
        },
        case: (d, el) => L.whileBusy(el, () => window.addAnalysisToCase(state.job, state.index)),
        'engine-settings': () => { goTo('binary-lab'); window.openBinaryLab('settings'); },
        'ai-settings': () => window.openSettingsSection?.('ai'),
        list: d => { Object.assign(state, { list: d.list, filter: '' }); renderList(); $('br-list').scrollTop = 0; },
        function: d => openFunction(d.address),
        show: d => { state.show = d.show; renderCode(); },
        'copy-code': async () => { const text = (state.show === 'both' ? ['source', 'assembly'] : [state.show]).map(id => state.code?.[id]).filter(Boolean).join('\n\n'); const ok = await copyText(text); toast(ok ? 'Copied the code.' : 'The code could not be copied.', ok ? 'success' : 'error'); },
        'save-note': async (d, el) => {
            // Another function can be open when the answer arrives.
            const address = state.address, notes = state.data.notes, text = $('br-note').value, at = draftKey(address);
            await L.whileBusy(el, async () => {
                notes[key(address)] = await request(`${base()}/functions/${encodeURIComponent(address)}/note`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text }) });
                if (state.drafts.get(at) === text) state.drafts.delete(at);
            });
            if (state.address === address) noteState();
        },
    };

    pane.addEventListener('click', event => {
        const util = event.target.closest('[data-br-util]');
        if (util) return show({ util: util.dataset.brUtil });
        if (event.target.closest('[data-bl-act="setup"]')) return window.openSettingsSection?.('analysis-tools');
        const el = event.target.closest('[data-br]');
        if (el && !el.disabled) actions[el.dataset.br]?.(el.dataset, el);
    });
    const edited = event => {
        const el = event.target, form = Object.keys(FORMS).find(id => el.closest(`[data-br-form="${id}"]`));
        if (el.id === 'br-filter') { state.query = el.value; state.limit = ROWS; renderHistory(); }
        else if (el.id === 'br-search') { state.filter = el.value; renderList(); }
        else if (el.id === 'br-note') noteState();
        else if (el.id === 'br-sample') { if (event.type === 'change') openSample(state.job, Number(el.value), { back: state.back }); }
        else if (form) { if (el.name === `${FORMS[form].prefix}-engine`) state.engine[form] = el.value; syncForm(form); }
    };
    pane.addEventListener('input', edited);
    pane.addEventListener('change', edited);

    // ---- Opening ----
    let pending = null;
    /** Opens a sample, and a function of it: { jobId, sampleIndex, address, back: { label, go } }. */
    window.openBinaryReversingEvidence = target => {
        pending = target;
        if (pane.getClientRects().length) window.openBinaryReversing(); else goTo('binary-reversing');
    };

    /** Without a target it shows what was open before. */
    window.openBinaryReversing = function () {
        const target = pending;
        pending = null;
        if (!pane.querySelector('.br-shell')) shell();
        if (target?.jobId) openSample(target.jobId, target.sampleIndex || 0, target);
        else show();
        refreshJobs();
        loadForms();
        clearInterval(poller);
        poller = setInterval(async () => {
            if (polling || document.hidden || !pane.getClientRects().length || !(state.jobs || []).some(L.isActive)) return;
            polling = true; // the next question would drop a slow answer
            await refreshJobs();
            polling = false;
        }, 2500);
    };

    window.MantisAIGate?.onChange(() => { if (state.ready) syncForm('enrich'); });
    window.addEventListener('analysis-tools-changed', () => { if (state.ready) loadForms(); });
    /** Another person signed in: drop what the last one loaded. */
    document.addEventListener('mantis:user-changed', () => {
        const shown = pane.getClientRects().length > 0 && pane.firstElementChild;
        state = fresh();
        Object.values(FORMS).forEach(form => { form.picker.files = []; form.picker.source = 'upload'; });
        pane.innerHTML = '';
        if (shown) window.openBinaryReversing();
    });
})();

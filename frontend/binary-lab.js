/**
 * Malware Analysis: New Analysis, Jobs and Engine Settings.
 *
 * The three views stay in the page, so selected files, unsaved settings and scroll positions survive a change of view.
 * paint() writes HTML only when it changed: a running job is read every few seconds and must not move what somebody reads.
 */
(function () {
    'use strict';

    const { icon, stateHtml, showProgress, menuHtml, markdown, formatDate, copyText, formatBytes, openModal } = window.MantisUtils;
    const $ = id => document.getElementById(id);
    const esc = value => escapeHtml(value == null ? '' : String(value));
    const count = (n, word) => `${Number(n).toLocaleString()} ${word}${Number(n) === 1 ? '' : 's'}`;
    const toast = (text, tone) => showNotification(text, tone);

    const TABS = { overview: 'Overview', report: 'Analysis Report', technical: 'Technical Details', external: 'External Intelligence', agentic: 'Agentic Analysis', deliverables: 'Deliverables', logs: 'Execution Logs' };
    const TECH = { functions: 'Functions', variables: 'Variables', strings: 'Strings', imports: 'Imports' };
    const PAGE = 100;

    const fresh = () => ({
        loaded: false, status: {}, settings: {}, jobs: [], view: 'new',
        starting: '',
        job: '', sample: 0, tab: 'overview', tech: 'functions', open: false, back: null, jobFilter: '',
        report: 'reader', text: '', kind: '', limit: PAGE, groups: new Set(), log: 'engine', follow: true, noise: true,
        busy: '', engine: '', dirty: false, touched: false, pendingPath: '',
    });
    const state = fresh();
    const cache = new Map();
    const controllers = {};
    let poller = null, polling = false, listRequest = 0;

    async function request(path, options = {}) {
        const response = await fetch(`${API_BASE}${path}`, options);
        const text = await response.text();
        let data = {};
        try { data = text ? JSON.parse(text) : {}; } catch (_) { data = { detail: text }; }
        if (!response.ok) throw new Error(typeof data.detail === 'string' && data.detail ? data.detail : `Request failed (${response.status})`);
        return data;
    }
    const post = (path, body) => request(path, { method: 'POST', ...(body ? { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : {}) });
    const jobUrl = (id, rest = '') => `/api/binary-lab/jobs/${encodeURIComponent(id)}${rest}`;
    const fileUrl = (id, path, download = false) => `${API_BASE}${jobUrl(id, `/artifacts/${path.split('/').map(encodeURIComponent).join('/')}`)}${download ? '?download=1' : ''}`;

    function paint(el, html) {
        if (!el || el.blHtml === html) return false;
        el.innerHTML = html;
        el.blHtml = html;
        return true;
    }

    const button = (label, glyph, act, { primary = false, data = '', off = '', small = true } = {}) =>
        `<button type="button" class="${primary ? 'sigma-btn-primary' : 'sigma-btn-secondary'} ${small ? 'hd-small' : ''}" data-bl-act="${act}" ${data} ${off ? `disabled title="${esc(off)}"` : ''}>${glyph ? icon(glyph) : ''} ${esc(label)}</button>`;
    const copyButton = (value, what) => `<button type="button" class="bl-icon-btn" data-bl-act="copy" data-value="${esc(value)}" data-what="${esc(what)}" title="Copy ${esc(what)}" aria-label="Copy ${esc(what)}">${icon('content_copy')}</button>`;
    /** One word with a dot. Used for engines, samples, steps and sources. */
    const stateWord = (tone, text) => `<span class="bl-state ${tone}">${esc(text)}</span>`;
    const alertHtml = (tone, html, actions = '') => `<div class="hd-alert ${tone}">${icon(tone === 'error' ? 'error' : tone === 'ok' ? 'check_circle' : 'info')}<div>${html}${actions ? `<div class="bl-alert-actions">${actions}</div>` : ''}</div></div>`;

    const sandboxKey = source => (localStorage.getItem(`ioc_${source}_key`) || '').trim();
    /** The settings already say which engines exist. A separate status request would look for all tools a second time. */
    function useSettings(settings) { state.settings = settings; state.status = { available: settings.engine_available, ida_available: settings.ida_available, ghidra_available: settings.ghidra_available }; }
    /** The server checks both again. */
    const isAdmin = () => { const user = window.MantisAuth?.getUser?.(); return !user || window.MantisAuth.isAdmin(); };

    // ---- Page ----
    function shell() {
        const pane = $('binary-lab-pane');
        if (!pane) return;
        pane.innerHTML = `<div class="bl-shell">
            <header class="page-header"><div class="page-header-main">
                <div class="page-header-title-row"><span class="material-symbols-outlined page-header-icon" data-nav-icon-tab="binary-lab" aria-hidden="true">memory</span><h1 class="page-header-title">Malware Analysis</h1></div>
                <p class="page-header-description">Reverse engineer a sample and get its code, findings and report in one place.</p>
            </div></header>
            <nav class="mantis-tabs bl-tabs" role="tablist" aria-label="Malware Analysis">
                <button type="button" role="tab" data-bl-view="new">New Analysis</button>
                <button type="button" role="tab" data-bl-view="jobs">Jobs <small id="bl-job-count"></small></button>
                <button type="button" role="tab" data-bl-view="settings">Engine Settings</button>
            </nav>
            <div id="bl-notice"></div>
            <main id="bl-content">${stateHtml('loading', 'Loading Malware Analysis')}</main></div>`;
    }

    function build() {
        $('bl-content').innerHTML = `<div data-bl-pane="new"></div><div data-bl-pane="jobs"></div><div data-bl-pane="settings"></div>`;
        buildNew();
        buildSettings();
        paneOf('jobs').innerHTML = `<div class="bl-jobs"><aside class="bl-job-pane" aria-label="Analysis jobs">
            <div class="bl-job-tools"><input type="search" class="hd-input" id="bl-job-filter" placeholder="Filter by file, status or job ID" aria-label="Filter jobs" autocomplete="off"><button type="button" class="bl-icon-btn" data-bl-act="refresh" title="Refresh jobs" aria-label="Refresh jobs">${icon('refresh')}</button></div>
            <div id="bl-job-list" class="dark-scroll"></div></aside>
            <section class="bl-detail" id="bl-detail"><div id="bl-head"></div><div id="bl-progress"></div><div id="bl-detail-nav"></div><div id="bl-body"></div></section></div>`;
        show(state.view);
    }
    const paneOf = view => $('binary-lab-pane')?.querySelector(`[data-bl-pane="${view}"]`);

    function show(view) {
        state.view = view in { new: 1, jobs: 1, settings: 1 } ? view : 'new';
        document.querySelectorAll('#binary-lab-pane [data-bl-view]').forEach(el => { const on = el.dataset.blView === state.view; el.classList.toggle('active', on); el.setAttribute('aria-selected', String(on)); });
        document.querySelectorAll('#binary-lab-pane [data-bl-pane]').forEach(el => { el.hidden = el.dataset.blPane !== state.view; });
        paint($('bl-notice'), state.status.available === false ? alertHtml('error', 'The analysis engine of MANTIS is not installed completely, so jobs cannot run. Reinstall MANTIS or restore <code>backend/omni_runtime</code>.') : '');
        if (state.view === 'jobs') renderJobs(); else renderCount();
        if (state.view === 'new') syncNew();
    }

    // ---- Samples of a new analysis ----
    const MACHINES = { 0x14c: 'x86', 0x8664: 'x64', 0xaa64: 'ARM64', 0x1c0: 'ARM', 0x1c4: 'ARM' };
    /** Reads the first bytes, so the page can say which engine a file needs. The server decides what it accepts. */
    async function inspect(file) {
        const name = file.name.toLowerCase();
        if (name.endsWith('.gpr')) return { kind: 'ghidra', text: 'Ghidra project', warn: 'A project also needs its .rep folder. Use a host path instead.' };
        if (name.endsWith('.gzf')) return { kind: 'ghidra', text: 'Ghidra archive' };
        if (!file.size) return { kind: 'unknown', text: 'Empty file', warn: 'This file is empty.' };
        const read = async (from, length) => new DataView(await file.slice(from, from + length).arrayBuffer());
        try {
            const head = await read(0, 64), magic = head.byteLength >= 4 ? head.getUint32(0) : 0;
            if (magic === 0x504b0304) return { kind: 'archive', text: 'ZIP archive' };
            if (magic >>> 8 === 0x494441) return { kind: 'ida', text: 'IDA database' };
            if (magic === 0x7f454c46) return { kind: 'native', text: head.getUint8(4) === 2 ? 'ELF, 64-bit' : 'ELF, 32-bit' };
            if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe].includes(magic)) return { kind: 'native', text: 'Mach-O' };
            if (magic >>> 16 === 0x4d5a && head.byteLength === 64) {
                const pe = await read(head.getUint32(60, true), 256);
                if (pe.byteLength < 26 || pe.getUint32(0) !== 0x50450000) return { kind: 'unknown', text: 'Damaged PE or DOS file' };
                const table = 24 + (pe.getUint16(24, true) === 0x20b ? 112 : 96) + 14 * 8;
                const managed = pe.byteLength >= table + 4 && pe.getUint32(table, true) !== 0;
                const machine = MACHINES[pe.getUint16(4, true)];
                const what = pe.getUint16(22, true) & 0x2000 ? 'DLL' : 'EXE';
                return managed ? { kind: 'dotnet', text: `.NET ${what}` } : { kind: 'native', text: `Windows ${what}${machine ? `, ${machine}` : ''}` };
            }
        } catch (_) { return { kind: 'unknown', text: 'Could not be read' }; }
        return { kind: 'unknown', text: 'Unknown type', warn: 'MANTIS may reject this file. It is not a known program, database or ZIP archive.' };
    }

    /** Files or a path on the host. New Analysis and the Reverse Engineering Utilities use it. */
    function samplePicker(prefix, { hint = 'PE, ELF, Mach-O, .NET, IDA databases, Ghidra archives, or a ZIP of them', onChange }) {
        const at = name => $(`${prefix}-${name}`);
        const picker = {
            files: [], source: 'upload',
            get path() { return at('path')?.value.trim() || ''; },
            get upload() { return picker.source === 'upload'; },
            get chosen() { return picker.upload ? picker.files.length > 0 : !!picker.path; },
            get kinds() { return picker.upload ? picker.files.map(row => row.info.kind) : []; },
            html: () => `<div id="${prefix}-samples"><div class="mantis-tabs bl-source-tabs" role="group" aria-label="Where the samples are"><button type="button" data-pick="source" data-source="upload">Upload files</button><button type="button" data-pick="source" data-source="path"><span class="on-workstation">Host path</span><span class="on-server">Shared storage</span></button></div>
                <div data-bl-source="upload"><label class="bl-drop" id="${prefix}-drop-zone"><input id="${prefix}-files" type="file" multiple>${icon('upload_file')}<span><strong id="${prefix}-drop-title">Drop files here or browse</strong><small>${esc(hint)}</small></span></label>
                    <div id="${prefix}-file-list"></div>
                    <label class="bl-inline bl-archive-row" id="${prefix}-archive-row" hidden>ZIP password <input class="hd-input" id="${prefix}-archive-password" type="text" autocomplete="off" spellcheck="false" placeholder="Common ones such as infected are tried"></label></div>
                <div data-bl-source="path"><div class="bl-path-row"><input class="hd-input hd-mono bl-path-input" id="${prefix}-path" type="text" autocomplete="off" spellcheck="false" aria-label="File or folder on the host" placeholder="${state.settings.host_platform === 'win32' || /Win/.test(navigator.platform) ? 'C:\\Samples' : '/opt/samples'}"><button type="button" class="sigma-btn-secondary hd-small bl-browse-btn" data-pick="browse">${icon('folder_open')} Browse</button></div>
                    <p class="hd-muted bl-path-note"><span class="on-workstation">A file or a folder that the computer running MANTIS can read.</span><span class="on-server">Files that your team uploaded in Settings, Deployment &amp; Storage.</span></p></div></div>`,
            mount() {
                const zone = at('drop-zone'), root = at('samples');
                ['dragenter', 'dragover'].forEach(type => zone.addEventListener(type, event => { event.preventDefault(); zone.classList.add('dragover'); }));
                ['dragleave', 'drop'].forEach(type => zone.addEventListener(type, event => { event.preventDefault(); zone.classList.remove('dragover'); }));
                zone.addEventListener('drop', event => {
                    const folders = [...event.dataTransfer.items || []].map(item => item.webkitGetAsEntry?.()).filter(entry => entry?.isDirectory).map(entry => entry.name);
                    if (folders.length) toast(window.isServerMode?.() ? 'Folders cannot be uploaded. Drop the files in them.' : 'Folders cannot be uploaded. Use Host path, or drop the files.', 'warning');
                    picker.add([...event.dataTransfer.files].filter(file => !folders.includes(file.name)));
                });
                at('files').addEventListener('change', event => { picker.add(event.target.files); event.target.value = ''; });
                at('path').addEventListener('input', () => { picker.source = 'path'; picker.sync(); onChange(); });
                root.addEventListener('click', event => {
                    const el = event.target.closest('[data-pick]'), what = el?.dataset.pick;
                    if (what === 'browse') return whileBusy(el, () => pick(at('path'), '/api/binary-lab/select-folder'));
                    if (what === 'source') { picker.source = el.dataset.source; picker.sync(); onChange(); }
                    if (what === 'remove') { picker.files.splice(Number(el.dataset.index), 1); picker.render(); at('files').focus(); }
                    if (what === 'clear') { picker.files = []; picker.render(); at('files').focus(); }
                });
                picker.render();
            },
            async add(list) {
                const added = [...list].filter(file => !picker.files.some(row => row.file.name === file.name && row.file.size === file.size && row.file.lastModified === file.lastModified)).map(file => ({ file, info: { kind: '', text: 'Reading' } }));
                if (!added.length) return;
                picker.files.push(...added);
                picker.source = 'upload';
                picker.render();
                await Promise.all(added.map(async row => { row.info = await inspect(row.file); }));
                picker.render();
            },
            render() {
                if (!at('samples')) return;
                const rows = picker.files.map((row, i) => `<tr><td><span class="bl-file-name" title="${esc(row.file.name)}">${esc(row.file.name)}</span>${row.info.warn ? `<small class="bl-warn-text">${esc(row.info.warn)}</small>` : ''}</td><td class="bl-nowrap">${esc(row.info.text)}</td><td class="bl-num">${formatBytes(row.file.size)}</td>
                    <td><button type="button" class="bl-icon-btn" data-pick="remove" data-index="${i}" title="Remove" aria-label="Remove ${esc(row.file.name)}">${icon('close')}</button></td></tr>`).join('');
                paint(at('file-list'), rows ? `<div class="hd-table-wrap bl-files dark-scroll" tabindex="0" role="region" aria-label="Selected samples"><table class="hd-table"><thead><tr><th>File</th><th>Type</th><th class="bl-num">Size</th><th><button type="button" class="bl-link" data-pick="clear">Clear</button></th></tr></thead><tbody>${rows}</tbody></table></div>` : '');
                at('drop-title').textContent = picker.files.length ? 'Drop more files or browse' : 'Drop files here or browse';
                at('archive-row').hidden = !picker.files.some(row => row.info.kind === 'archive');
                picker.sync();
                onChange();
            },
            sync() {
                at('samples').querySelectorAll('[data-bl-source]').forEach(el => { el.hidden = el.dataset.blSource !== picker.source; });
                at('samples').querySelectorAll('[data-source]').forEach(el => el.setAttribute('aria-pressed', String(el.dataset.source === picker.source)));
            },
            usePath(path) { picker.source = 'path'; at('path').value = path; picker.sync(); onChange(); },
            clear() { picker.files = []; if (at('path')) { at('path').value = ''; at('archive-password').value = ''; } picker.render(); },
            /** What was chosen, for the summary next to the form. */
            summary: () => `<p class="bl-plan-what">${!picker.chosen ? `<span class="hd-muted">${picker.upload ? 'Add a sample to start.' : window.isServerMode?.() ? 'Choose a shared file to start.' : 'Enter a host path to start.'}</span>` : picker.upload ? `<strong>${count(picker.files.length, 'file')}</strong>, ${formatBytes(picker.files.reduce((sum, row) => sum + row.file.size, 0))}` : `<span class="hd-mono">${esc(picker.path.replace(/^staging:samples\//, ''))}</span>`}</p>`,
            /** Starts a job with these samples. The selection is cleared only if the server accepted it. */
            async start(settings) {
                let job;
                if (picker.upload) {
                    const form = new FormData();
                    picker.files.forEach(row => form.append('files', row.file));
                    form.append('config', JSON.stringify({ ...settings, archive_password: at('archive-password').value }));
                    job = await request('/api/binary-lab/jobs/upload', { method: 'POST', body: form });
                } else job = await post('/api/binary-lab/jobs/path', { path: picker.path, settings });
                picker.clear();
                return job;
            },
        };
        return picker;
    }
    const picker = samplePicker('bl', { onChange: () => syncNew() });

    // ---- Analysis options, the same component for one run and for the saved defaults ----
    const option = (id, label, hint, on, tag = '') => `<label class="bl-toggle"><input id="${id}" type="checkbox" ${on ? 'checked' : ''}><span class="bl-switch" aria-hidden="true"><i></i></span><span class="bl-toggle-copy"><strong>${esc(label)}${tag ? ` <em>${esc(tag)}</em>` : ''}</strong><small>${esc(hint)}</small></span></label>`;
    const section = (title, text, body, cls = '') => `<section class="bl-section ${cls}"><div class="bl-section-head"><h2>${title}</h2>${text ? `<p>${text}</p>` : ''}</div><div class="bl-section-body">${body}</div></section>`;
    const fold = (id, title, body) => `<details class="bl-fold" id="${id}"><summary><strong>${title}</strong><span data-summary></span></summary><div class="bl-fold-body">${body}</div></details>`;

    function optionSections(prefix) {
        const s = state.settings, run = prefix === 'bl-run';
        const keyText = source => window.MantisApiKeysUI.keyState(source, { browserOnly: true }).text;
        const service = (id, label, tag, hint, source) => {
            const key = !!sandboxKey(source);
            return option(id, label, key ? hint : keyText(source), false, tag).replace('<input ', key ? '<input ' : '<input disabled ').replace('bl-toggle"', key ? 'bl-toggle"' : 'bl-toggle disabled"');
        };
        const services = !run ? '' : `
            ${service('bl-sandbox-vt', 'VirusTotal', '', 'Looks up the SHA-256. The file stays here unless you choose an upload.', 'vt')}
            <div class="bl-child" id="bl-vt-mode-row" hidden><label class="bl-inline">Send <select class="hd-input" id="bl-sandbox-vt-mode"><option value="lookup">SHA-256 only</option><option value="submit">The sample file, visible to VirusTotal customers</option></select></label></div>
            ${service('bl-sandbox-triage', 'Triage', 'Uploads the sample', 'Runs the sample in the public Triage cloud.', 'triage')}
            ${service('bl-sandbox-ktip', 'Kaspersky Sandbox', 'Uploads the sample', 'Results are never given to AI.', 'tip')}
            ${service('bl-similarity-ktip', 'Kaspersky Similarity', 'Uploads the sample', 'Results are never given to AI.', 'tip')}`;
        const provider = `<div class="bl-ai-line" id="${prefix}-ai-line"></div><div id="${prefix}-ai-provider-mount" class="bl-ai-mount" hidden></div>`;
        const report = option(`${prefix}-analyze`, 'Write an analysis report', 'Sends excerpts of the decompiled code to the AI provider.', s.analyze_workspace);
        return (run ? '' : `${section('AI provider', '', provider)}<div class="bl-section bl-defaults"><div class="bl-section-head"><h2>Defaults for new analyses</h2></div><p class="hd-muted">You can change these for each analysis. Sandboxes are always chosen for one analysis and are never on by default.</p></div>`)
            + section('Core analysis', '', option(`${prefix}-workspace`, 'Export the workspace', 'Saves code, functions, strings and imports as files. Technical Details and the AI report need them.', s.generate_workspace))
            + section('AI assistance', '', run ? provider + report : report)
            + section('More options', '', fold(`${prefix}-advanced`, 'Advanced reverse engineering', `
                ${option(`${prefix}-rename-functions`, 'Name functions with AI', 'Replaces names such as sub_401000 in the IDA database.', s.rename_functions)}
                <div class="bl-child">${option(`${prefix}-rename-address`, 'Keep the address in the name', 'For example parse_config_401000.', s.rename_functions_with_address)}</div>
                ${option(`${prefix}-rename-variables`, 'Name variables with AI', 'Replaces names such as v4 in the decompiled code.', s.rename_variables)}
                <div class="bl-child">${option(`${prefix}-cache`, 'Reuse names from earlier samples', 'Saves AI requests for functions that MANTIS already named.', s.use_rename_cache)}</div>
                ${option(`${prefix}-autonomous`, 'Investigate inside the IDA database', 'AI follows calls and references step by step. Slower, and uses more tokens.', s.autonomous_investigation)}
                ${option(`${prefix}-recursive`, 'Include subfolders', 'Applies to a folder on the host.', s.recursive)}
                <label class="bl-inline">.NET assemblies <select class="hd-input" id="${prefix}-dotnet"><option value="decompile">Decompile with ILSpy</option><option value="skip" ${s.dotnet_mode === 'skip' ? 'selected' : ''}>Skip</option></select></label>`)
                + fold(`${prefix}-external`, 'External intelligence and sandboxes', `
                ${option(`${prefix}-attribution`, 'Threat attribution lookup', 'Compares hashes and indicators with local intelligence and with ORKL, abuse.ch, SANS and RIPE.', s.threat_attribution_lookup, 'Sends hashes and indicators')}${services}`));
    }

    /** Turns an option off for a reason and says why. The own value of the option is kept. */
    function lock(prefix, name, reason, forced = false) {
        const input = $(`${prefix}-${name}`), row = input?.closest('.bl-toggle');
        if (!row) return;
        const hint = row.querySelector('small');
        hint.dataset.hint ??= hint.textContent;
        hint.textContent = reason || hint.dataset.hint;
        if (reason && !input.disabled) { input.dataset.own = input.checked ? '1' : ''; if (forced) input.checked = true; }
        if (!reason && input.disabled) { input.checked = !!input.dataset.own; delete input.dataset.own; }
        input.disabled = !!reason;
        row.classList.toggle('disabled', !!reason);
    }
    const own = id => { const el = $(id); return !!el && (el.disabled && el.dataset.own !== undefined ? el.dataset.own === '1' : el.checked); };
    const active = id => { const el = $(id); return !!el && !el.disabled && el.checked && !el.closest('[hidden].bl-child'); };

    function syncOptions(prefix) {
        if (!$(`${prefix}-workspace`)) return;
        const ghidra = (prefix === 'bl-run' ? runEngine() : $('bl-set-disassembler').value) === 'ghidra';
        const ida = ghidra ? 'Needs IDA Pro.' : '';
        lock(prefix, 'workspace', ghidra ? 'Always part of an analysis with Ghidra.' : '', true);
        lock(prefix, 'rename-functions', ida);
        lock(prefix, 'rename-variables', ida);
        lock(prefix, 'autonomous', ida);
        lock(prefix, 'analyze', ghidra || $(`${prefix}-workspace`).checked ? '' : 'Needs the exported workspace.');
        const names = active(`${prefix}-rename-functions`), variables = active(`${prefix}-rename-variables`);
        $(`${prefix}-rename-address`).closest('.bl-child').hidden = !names;
        $(`${prefix}-cache`).closest('.bl-child').hidden = !names && !variables;
        if (prefix === 'bl-run') $('bl-vt-mode-row').hidden = !active('bl-sandbox-vt');
        const on = (...ids) => ids.filter(id => active(id)).length;
        const say = (id, n, none) => { $(id).querySelector('[data-summary]').textContent = n ? `${n} on` : none; };
        say(`${prefix}-advanced`, on(...['rename-functions', 'rename-variables', 'autonomous'].map(n => `${prefix}-${n}`)), 'Off');
        say(`${prefix}-external`, on(`${prefix}-attribution`, ...(prefix === 'bl-run' ? ['bl-sandbox-vt', 'bl-sandbox-triage', 'bl-sandbox-ktip', 'bl-similarity-ktip'] : [])), 'Off');
        const ai = aiState(prefix), openNow = !$(`${prefix}-ai-provider-mount`).hidden;
        paint($(`${prefix}-ai-line`), `<span class="bl-ai-name">${ai.label ? `<strong>${esc(ai.label)}</strong>${ai.model ? ` <code>${esc(ai.model)}</code>` : ''}` : '<strong>No AI provider</strong>'}</span>${stateWord(ai.ok ? 'ok' : 'warn', ai.note)}
            <span class="hd-muted">${ai.inherited ? 'From MANTIS AI Settings' : prefix === 'bl-run' ? 'Only for this run' : 'Only for Malware Analysis'}</span>
            <button type="button" class="bl-link" data-bl-act="ai-change" data-prefix="${prefix}" data-bl-ai-change="${prefix}" aria-expanded="${openNow}">${openNow ? 'Close' : 'Change'}</button>`);
    }

    function aiState(prefix) {
        const payload = controllers[prefix]?.getPayload() || { use_mantis_ai: state.settings.use_mantis_ai !== false, provider: state.settings.provider, model: state.settings.model };
        if (payload.use_mantis_ai) {
            const saved = state.settings.mantis_ai_summary || {}, gate = window.MantisAIGate?.status;
            const known = gate && gate.state !== 'unknown', ok = known ? gate.available : !!saved.available;
            const why = { not_configured: 'Not set up', disconnected: 'Not connected', disabled: 'Turned off' }[known ? gate.state : ''] || 'Not set up';
            return { inherited: true, ok, label: saved.provider_label || saved.provider || '', model: saved.model, local: saved.category === 'local', note: ok ? (saved.verification?.status === 'verified' ? 'Connection tested' : 'Ready, not tested') : why };
        }
        const meta = (state.settings.providers || []).find(p => p.id === payload.provider), saved = state.settings.provider_configs?.[payload.provider] || {};
        const missing = meta?.api_key_required && !payload.api_key && !saved.api_key_set ? 'API key missing' : ['api_key', 'local'].includes(meta?.category) && !payload.model ? 'Model missing' : meta?.requires_oauth && !meta.account_status?.connected ? 'Not signed in' : '';
        return { inherited: false, ok: !missing, label: meta?.label || payload.provider || '', model: payload.model, local: meta?.category === 'local', note: missing || (saved.verification?.status === 'verified' ? 'Connection tested' : 'Ready, not tested') };
    }

    function mountAi(prefix) {
        const mount = $(`${prefix}-ai-provider-mount`);
        if (!mount || !window.MantisAIProviderUI) return;
        controllers[prefix] = window.MantisAIProviderUI.createController({
            profile: 'binary_lab', prefix, showSaveButton: false, showInheritToggle: true, showAdvancedLimits: true,
            onChange: updated => { state.settings = updated; syncOptions(prefix); if (prefix === 'bl-run') syncNew(); },
        });
        controllers[prefix].mount(mount, state.settings);
        mount.hidden = prefix === 'bl-run' || state.settings.use_mantis_ai !== false;
    }

    // ---- New Analysis ----
    function buildNew() {
        paneOf('new').innerHTML = `<div class="bl-new"><div class="bl-panel">
            ${section('Samples', '', picker.html())}
            ${section('Engine', '', '<div id="bl-engines"></div>')}
            <div id="bl-run-options"></div></div>
            <aside class="bl-plan" aria-label="What will run"><h2>What will run</h2><div id="bl-plan"></div><button type="button" id="bl-start" class="sigma-btn-primary bl-start" data-bl-act="start">${icon('play_arrow')} <span>Start Analysis</span></button></aside></div>`;
        picker.mount();
        buildRunOptions();
        window.DeploymentMode?.enhanceFeatureViews?.();
    }

    function buildRunOptions() {
        const box = $('bl-run-options');
        if (!box) return;
        const open = [...box.querySelectorAll('details[open]')].map(el => el.id);
        box.innerHTML = optionSections('bl-run');
        open.forEach(id => { $(id).open = true; });
        state.touched = false;
        mountAi('bl-run');
        syncNew();
        window.MantisAIGate?.apply();
    }

    const engineReady = id => !!state.status[`${id}_available`];
    /** Found is not the same as working. Only a check in Analysis Tools shows that an engine runs. */
    const readiness = id => { const found = (state.settings.engines || []).find(row => row.id === id)?.state; return found === 'verified' ? stateWord('ok', 'Verified') : found === 'failed' ? stateWord('bad', 'Check failed') : stateWord('idle', 'Not verified'); };
    /** The engine for native code: the choice of the analyst, else the saved default, else the one that is there. */
    function runEngine(saved = false) {
        const wanted = (!saved && state.engine) || (state.settings.disassembler === 'ghidra' ? 'ghidra' : 'ida');
        return engineReady(wanted) ? wanted : ['ida', 'ghidra'].find(engineReady) || '';
    }

    function enginesHtml(group, chosen, idaText = 'Decompiler and AI naming') {
        const row = (id, name, text) => {
            const ready = engineReady(id);
            return `<div class="bl-engine ${chosen === id ? 'is-on' : ''} ${ready ? '' : 'is-off'}"><label><input type="radio" name="${group}" value="${id}" ${chosen === id ? 'checked' : ''} ${ready ? '' : 'disabled'}><span><strong>${name}</strong><small>${ready ? text : 'Not set up'}</small></span></label>${ready ? readiness(id) : isAdmin() ? `<button type="button" class="bl-link" data-bl-act="setup" data-engine="${id}">Set up</button>` : ''}</div>`;
        };
        return `<div class="bl-engines" role="radiogroup" aria-label="Engine for native code">${row('ida', 'IDA Pro', idaText)}${row('ghidra', 'Ghidra', 'Decompiler and project file')}</div>`;
    }

    function readOptions(prefix, forSaving = false) {
        const read = name => (forSaving ? own : active)(`${prefix}-${name}`);
        const ghidra = !forSaving && runEngine() === 'ghidra';
        return {
            rename_functions: read('rename-functions'), rename_functions_with_address: read('rename-address'), rename_variables: read('rename-variables'),
            generate_workspace: ghidra || read('workspace'), analyze_workspace: read('analyze'), autonomous_investigation: read('autonomous'),
            threat_attribution_lookup: read('attribution'), recursive: read('recursive'), use_rename_cache: own(`${prefix}-cache`),
            dotnet_mode: $(`${prefix}-dotnet`)?.value || 'decompile',
            ...(controllers[prefix]?.getPayload() || { use_mantis_ai: state.settings.use_mantis_ai !== false }),
        };
    }

    function runOverrides() {
        const service = (id, source) => active(id) ? sandboxKey(source) : '';
        const triage = service('bl-sandbox-triage', 'triage'), vt = service('bl-sandbox-vt', 'vt'), sandbox = service('bl-sandbox-ktip', 'tip'), similar = service('bl-similarity-ktip', 'tip');
        return {
            sandbox: { triage_enabled: !!triage, triage_key: triage, vt_enabled: !!vt, vt_key: vt, vt_mode: $('bl-sandbox-vt-mode')?.value || 'lookup',
                ktip_sandbox_enabled: !!sandbox, ktip_sandbox_key: sandbox, ktip_similarity_enabled: !!similar, ktip_similarity_key: similar },
            disassembler: runEngine() || state.settings.disassembler || 'ida',
            ...readOptions('bl-run'),
        };
    }

    /** What the current choices mean: steps, data that leaves this computer, and what is missing. */
    function plan() {
        const run = runOverrides(), engine = runEngine(), { path, upload, kinds, chosen } = picker;
        const managed = kinds.filter(kind => kind === 'dotnet').length, onlyManaged = managed > 0 && managed === kinds.length;
        const native = kinds.some(kind => ['native', 'ida', 'ghidra'].includes(kind)), unsure = !upload || kinds.some(kind => ['archive', 'unknown', ''].includes(kind));
        const name = { ida: 'IDA Pro', ghidra: 'Ghidra' }[engine], ai = aiState('bl-run');
        const nativeAi = !onlyManaged && (run.rename_functions || run.rename_variables || run.autonomous_investigation);
        const report = run.analyze_workspace || (managed && run.autonomous_investigation);
        const usesAi = nativeAi || report, uploads = [];
        const steps = [], leaves = [], problems = [];
        if (!onlyManaged && name) steps.push(`Disassemble and decompile with ${name}`);
        if (managed || (!chosen && !name)) steps.push(run.dotnet_mode === 'skip' && !run.autonomous_investigation ? 'Skip .NET assemblies' : 'Decompile .NET with ILSpy');
        if (!onlyManaged && run.rename_functions) steps.push('Name functions with AI');
        if (!onlyManaged && run.rename_variables) steps.push('Name variables with AI');
        if (!onlyManaged && run.autonomous_investigation) steps.push('Investigate the database with AI');
        if (run.generate_workspace || onlyManaged) steps.push('Export the workspace');
        if (run.threat_attribution_lookup) { steps.push('Look up threat attribution'); leaves.push('Hashes and indicators, to ORKL, abuse.ch, SANS and RIPE'); }
        if (report) steps.push('Write the analysis report with AI');
        if (usesAi) leaves.push(ai.local ? `Decompiled code, to your own AI server (${ai.label})` : `Decompiled code, to ${ai.label || 'the AI provider'}`);
        const box = run.sandbox;
        if (box.vt_enabled) { steps.push('Check VirusTotal'); if (box.vt_mode === 'submit') uploads.push('VirusTotal'); else leaves.push('SHA-256, to VirusTotal'); }
        if (box.triage_enabled) { steps.push('Run in Triage'); uploads.push('Triage'); }
        if (box.ktip_sandbox_enabled) { steps.push('Run in Kaspersky Sandbox'); uploads.push('Kaspersky Sandbox'); }
        if (box.ktip_similarity_enabled) { steps.push('Compare with Kaspersky Similarity'); uploads.push('Kaspersky Similarity'); }
        if (uploads.length) leaves.unshift(`The sample file, to ${uploads.join(', ')}`);

        const setup = '<button type="button" class="bl-link" data-bl-act="setup">Set up an engine</button>';
        if (native && !managed && !name) problems.push(['error', 'These samples need IDA Pro or Ghidra. Neither is set up.', setup]);
        else if (native && !name) problems.push(['warn', 'Only the .NET files can be analyzed. The others need IDA Pro or Ghidra.', setup]);
        else if (!name && (unsure || !chosen)) problems.push(['warn', 'Without IDA Pro or Ghidra, only .NET files can be analyzed.', setup]);
        if (kinds.includes('ida') && engine === 'ghidra') problems.push(['warn', 'An IDA database needs IDA Pro.', '']);
        if (kinds.includes('ghidra') && !engineReady('ghidra')) problems.push(['warn', 'A Ghidra archive needs Ghidra.', setup]);
        if (managed && run.dotnet_mode === 'skip' && !run.autonomous_investigation) problems.push([onlyManaged ? 'error' : 'warn', onlyManaged ? 'All samples are .NET files, and .NET is set to Skip.' : `${count(managed, '.NET file')} will be skipped.`, '<button type="button" class="bl-link" data-bl-act="dotnet-on">Decompile them</button>']);
        if (usesAi && !ai.ok) problems.push(['error', `AI steps are on, but the AI provider cannot be used: ${ai.note.toLowerCase()}.`, `<button type="button" class="bl-link" data-bl-act="ai-off">Run without AI</button> <button type="button" class="bl-link" data-bl-act="ai-setup">Set up AI</button>`]);
        if (!upload && /\.zip$/i.test(path)) problems.push(['warn', 'A ZIP archive must be uploaded. It is not opened from a path or the shared storage.', '']);
        if (state.status.available === false) problems.push(['error', 'The analysis engine of MANTIS is not installed.', '']);
        return { run, chosen, upload, path, steps, leaves, uploads, problems, blocked: !chosen || problems.some(p => p[0] === 'error') };
    }

    function syncNew() {
        if (!$('bl-run-workspace')) return;
        paint($('bl-engines'), enginesHtml('bl-run-engine', runEngine()));
        syncOptions('bl-run');
        const p = plan();
        paint($('bl-plan'), `${picker.summary()}
            <ol class="bl-plan-steps">${p.steps.map(text => `<li>${esc(text)}</li>`).join('')}</ol>
            <h3>Leaves this computer</h3>${p.leaves.length ? `<ul class="bl-plan-leaves">${p.leaves.map(text => `<li>${esc(text)}</li>`).join('')}</ul>` : '<p class="hd-muted">Nothing. The analysis is local.</p>'}
            ${p.problems.map(([tone, text, action]) => alertHtml(tone, esc(text), action)).join('')}`);
        const start = $('bl-start');
        start.disabled = !!state.starting || p.blocked;
        start.querySelector('span:last-child').textContent = state.starting || 'Start Analysis';
        start.title = !p.chosen ? 'Add a sample first' : p.blocked ? 'Solve the problem above first' : '';
    }

    async function startAnalysis() {
        const p = plan();
        if (p.blocked || state.starting) return;
        if (p.uploads.length && !await window.mantisConfirm({ title: 'Upload the samples?', message: `The sample files will be sent to ${p.uploads.join(', ')}. This cannot be undone, and others may be able to see them. Continue only if you are allowed to share them.`, confirmText: 'Upload and Start' })) return;
        state.starting = p.upload ? 'Uploading' : 'Starting';
        syncNew();
        try {
            const job = await picker.start(p.run);
            state.jobs = [job, ...state.jobs.filter(row => row.job_id !== job.job_id)];
            openJob(job.job_id, 0);
            toast('Analysis started.', 'success');
        } catch (error) { toast(error.message, 'error'); }
        state.starting = '';
        syncNew();
        refreshJobs();
    }

    // ---- Jobs ----
    const RUNNING = ['queued', 'running', 'cancelling'];
    const isActive = job => RUNNING.includes(job?.status);
    const reportRunning = job => (job?.samples || []).some(s => Object.values(s.sandbox || {}).some(item => RUNNING.includes(item.status)));
    const STATUS = { queued: ['Queued', 'run'], running: ['Running', 'run'], cancelling: ['Stopping', 'run'], complete: ['Completed', 'ok'], success: ['Completed', 'ok'], failed: ['Failed', 'bad'], error: ['Failed', 'bad'], cancelled: ['Cancelled', 'idle'], interrupted: ['Interrupted', 'warn'] };
    const statusOf = item => item?.summary?.failed && item.status === 'complete' ? ['Completed with errors', 'warn'] : STATUS[item?.status] || [String(item?.status || 'Unknown'), 'idle'];
    const statusHtml = item => { const [text, tone] = statusOf(item); return stateWord(tone, text); };
    const jobName = job => job.samples?.[0]?.name || 'Analysis';
    const jobMore = job => Math.max(0, (job.samples || []).length - 1);
    const jobDate = job => job.created_at || job.started_at || '';
    const shortDate = value => { const date = new Date(value); return Number.isNaN(date.getTime()) ? '' : date.toLocaleString(undefined, { month: 'short', day: 'numeric', ...(date.getFullYear() === new Date().getFullYear() ? { hour: '2-digit', minute: '2-digit' } : { year: 'numeric' }) }); };
    const current = () => state.jobs.find(job => job.job_id === state.job);
    const sampleOf = job => job?.samples?.[state.sample];
    const isDotnet = sample => sample?.kind === 'dotnet_assembly';
    const usesGhidra = job => job.settings?.disassembler === 'ghidra' || (job.samples || []).some(s => s.result?.disassembler === 'ghidra');
    const engineName = (job, sample) => isDotnet(sample) ? 'ILSpy' : usesGhidra(job) ? 'Ghidra' : 'IDA Pro';
    const hasWorkspace = sample => !!sample?.result?.workspace_path;
    /** The files that MANTIS describes for one sample. A job with one sample may have an older report without an index. */
    const outputOf = (job, index = state.sample) => (job.reports || []).find(r => r.sample_index === index ? r.sample_sha256 === job.samples[index]?.sha256 : r.sample_index == null && job.samples.length === 1);
    const reportOf = (job, index) => { const found = outputOf(job, index); return found?.has_report === false ? null : found; };

    function renderCount() { const el = $('bl-job-count'); if (el) el.textContent = state.jobs.length || ''; }

    function renderJobs() {
        renderCount();
        const pane = paneOf('jobs');
        if (!pane) return;
        pane.firstElementChild.classList.toggle('is-open', state.open);
        renderList();
        renderDetail();
    }

    function renderList() {
        const words = state.jobFilter.trim().toLowerCase();
        const rows = [...state.jobs].sort((a, b) => jobDate(b).localeCompare(jobDate(a))).filter(job => !words || [job.job_id, statusOf(job)[0], ...(job.samples || []).flatMap(s => [s.name, s.sha256])].join(' ').toLowerCase().includes(words));
        $('bl-job-filter').closest('.bl-job-tools').hidden = !state.jobs.length;
        paint($('bl-job-list'), rows.map(job => `<button type="button" class="bl-job" data-bl-act="open-job" data-job-id="${esc(job.job_id)}" ${job.job_id === state.job ? 'aria-current="true"' : ''}>
            <span class="bl-job-name"><span title="${esc(jobName(job))}">${esc(jobName(job))}</span>${jobMore(job) ? `<small>+${jobMore(job)}</small>` : ''}</span>
            <span class="bl-job-meta">${statusHtml(job)}<time title="${esc(formatDate(jobDate(job)))}">${esc(shortDate(jobDate(job)))}</time></span></button>`).join('')
            || (state.jobs.length ? '<p class="hd-muted bl-pad">No job matches the filter.</p>' : '<p class="hd-muted bl-pad">No jobs yet.</p>'));
    }

    // ---- What was done with one sample ----
    const STAGES = { 'opening in ida': 'core', 'scanning functions': 'core', 'ghidra auto-analysis': 'core', 'exporting .net workspace': 'core', 'renaming functions': 'names', 'renaming variables': 'variables', 'investigating sample': 'investigate', 'exporting ai workspace': 'workspace', 'analyzing ai workspace': 'report', 'generating reports': 'report', 'threat attribution lookup': 'attribution' };
    const stageKey = text => STAGES[String(text || '').toLowerCase()] || '';
    const STEP = { done: ['Done', 'ok'], failed: ['Failed', 'bad'], skipped: ['Skipped', 'idle'], off: ['Not selected', 'idle'], na: ['Does not apply', 'idle'], waiting: ['Waiting', 'idle'], running: ['Running', 'run'], missed: ['Not reached', 'idle'], none: ['No result recorded', 'warn'] };

    /** States only what the job recorded. A step without a result is never shown as done. */
    function steps(job, index = state.sample) {
        const sample = job.samples[index], s = job.settings || {}, r = sample.result || {}, managed = isDotnet(sample), ghidra = !managed && usesGhidra(job);
        const seen = (job.events || []).filter(e => e.kind === 'sample_stage' && (e.index ?? index) === index).map(e => stageKey(e.stage)).filter(Boolean);
        const last = seen[seen.length - 1] || 'core', ended = sample.status === 'complete', ran = sample.status === 'running';
        const renamed = (x, key) => x && [`${x[key] ?? x.renamed ?? 0} renamed`, x.failed && `${x.failed} failed`, x.skipped && `${x.skipped} skipped`].filter(Boolean).join(', ');
        const failed = r.workspace_analysis?.status === 'failed';
        const list = [
            ['core', managed ? 'Decompile with ILSpy' : `Disassemble and decompile with ${ghidra ? 'Ghidra' : 'IDA Pro'}`, true, true, ended ? ' ' : ''],
            ['names', 'Name functions with AI', s.rename_functions, !managed && !ghidra, renamed(r.function_rename, 'renamed')],
            ['variables', 'Name variables with AI', s.rename_variables, !managed && !ghidra, renamed(r.variable_rename, 'variables_renamed')],
            ['investigate', 'Investigate the database with AI', s.autonomous_investigation, !managed && !ghidra, r.autonomous_investigation && count(r.autonomous_investigation.findings_count || 0, 'finding')],
            ['workspace', 'Export the workspace', s.generate_workspace !== false || managed, true, r.workspace_path && ' '],
            ['attribution', 'Look up threat attribution', s.threat_attribution_lookup, true, r.threat_attribution_report && ' '],
            ['report', 'Write the analysis report with AI', s.analyze_workspace || (managed && s.autonomous_investigation), true, (r.workspace_analysis_report || reportOf(job, index)?.has_report) && ' '],
        ];
        return list.map(([key, label, on, applies, result]) => {
            let is, detail = '';
            if (result) { is = 'done'; detail = result.trim(); }
            else if (!applies) is = 'na';
            else if (!on) is = 'off';
            else if (r.status === 'skipped') is = 'skipped';
            else if (key === 'report' && failed) { is = 'failed'; detail = r.workspace_analysis.message || ''; }
            else if (ran) is = key === (stageKey(sample.stage) || stageKey(job.current_stage) || last) ? 'running' : seen.includes(key) ? 'done' : 'waiting';
            else if (sample.status === 'queued') is = 'waiting';
            else if (ended) is = 'none';
            else is = key === last ? (sample.status === 'failed' ? 'failed' : 'missed') : seen.includes(key) ? 'done' : 'missed';
            return { key, label, is, detail };
        });
    }
    const stepsHtml = rows => `<ul class="bl-steps">${rows.map(row => `<li class="is-${row.is}"><span>${esc(row.label)}</span>${stateWord(STEP[row.is][1], STEP[row.is][0])}${row.detail ? `<small>${esc(row.detail)}</small>` : ''}</li>`).join('')}</ul>`;

    // ---- Data of the open job, read once and kept ----
    function need(key, load, again = false) {
        let entry = cache.get(key);
        if (entry && (!again || entry.loading)) return entry;
        entry ||= {};
        cache.set(key, entry);
        entry.loading = true;
        Promise.resolve().then(load).then(data => { entry.data = data; entry.error = ''; }, error => { entry.error = error.message; })
            .then(() => { entry.loading = false; if (cache.get(key) === entry && state.view === 'jobs' && key.includes(state.job)) renderDetail(); });
        return entry;
    }
    const forget = jobId => [...cache.keys()].forEach(key => { if (key.includes(jobId)) cache.delete(key); });
    const mark = (job, name, rest = '') => `${name}|${job.job_id}|${state.sample}|${sampleOf(job)?.status}|${rest}`;
    const catalogs = (job, again) => need(mark(job, 'catalogs'), () => request(jobUrl(job.job_id, `/catalogs?sample_index=${state.sample}`)), again);
    const artifacts = job => need(`files|${job.job_id}|${job.status}|${job.finished_at || ''}`, () => request(jobUrl(job.job_id, '/artifacts')));
    const engineLog = (job, again) => need(mark(job, 'log'), () => request(jobUrl(job.job_id, `/ida-log?sample_index=${state.sample}`)), again);
    const textFile = (job, path) => need(mark(job, 'text', path), async () => {
        const response = await fetch(fileUrl(job.job_id, path));
        if (!response.ok) throw new Error(`The file could not be read (${response.status}).`);
        return response.text();
    });
    const again = '<button type="button" class="sigma-btn-secondary hd-small" data-bl-act="reload">Try Again</button>';
    const loading = title => stateHtml('loading', title);
    const failed = (title, entry) => stateHtml('error', title, entry.error, again);

    // ---- One job ----
    function renderDetail() {
        const job = current(), box = $('bl-detail');
        if (!box) return;
        if (!job) {
            ['bl-progress', 'bl-detail-nav', 'bl-body'].forEach(id => paint($(id), ''));
            paint($('bl-head'), stateHtml('empty', state.jobs.length ? 'Choose a job' : 'No analysis yet', state.jobs.length ? '' : 'Finished and running analyses appear here.', state.jobs.length ? '' : '<button type="button" class="sigma-btn-primary" data-bl-act="go-new">New Analysis</button>'));
            return;
        }
        state.sample = Math.min(state.sample, Math.max(0, (job.samples || []).length - 1));
        const sample = sampleOf(job), total = job.samples.length, sum = job.summary || {}, on = isActive(job);
        const parts = total > 1 ? [`${total} samples`, sum.failed && `${sum.failed} failed`].filter(Boolean).join(', ') : '';
        const done = !on && (hasWorkspace(sample) || reportOf(job)), restart = ['failed', 'cancelled', 'interrupted', 'error'].includes(job.status);
        paint($('bl-head'), `<div class="bl-back">${state.back ? button(state.back.label, 'arrow_back', 'back') : ''}<span class="bl-narrow">${button('All Jobs', 'arrow_back', 'list')}</span></div>
            <div class="bl-head-row"><div class="bl-head-main"><h2>${esc(jobName(job))}${total > 1 ? ` <small>and ${count(total - 1, 'more sample')}</small>` : ''}</h2>
                <p class="bl-facts">${statusHtml(job)}<span>${esc(engineName(job, total === 1 ? sample : null))}</span><time>${esc(formatDate(jobDate(job)))}</time>${parts ? `<span>${parts}</span>` : ''}</p></div>
            <div class="bl-actions">${on ? button(job.status === 'cancelling' ? 'Stopping' : 'Stop', 'stop', 'cancel', { off: job.status === 'cancelling' ? 'The current step ends first' : '' }) : ''}
                ${restart ? button('Resume', 'play_arrow', 'resume', { primary: true }) : ''}
                ${button(total > 1 ? 'Add Sample to Case' : 'Add to Case', 'add', 'case', { off: on ? 'Available when the analysis has ended' : done || sample?.sha256 ? '' : 'This sample has no result' })}
                ${menuHtml(`<button type="button" data-bl-act="zip" ${artifactCount(job) ? '' : 'disabled title="This job has no files"'}>${icon('folder_zip')} Download all files as ZIP</button>
                    <button type="button" data-bl-act="copy" data-value="${esc(job.job_id)}" data-what="job ID">${icon('content_copy')} Copy job ID</button>
                    ${job.output_root ? `<button type="button" data-bl-act="copy" data-value="${esc(job.output_root)}" data-what="output folder">${icon('content_copy')} Copy output folder</button>` : ''}
                    ${isAdmin() ? `<button type="button" class="danger" data-bl-act="delete" ${on ? 'disabled title="Stop the job first"' : ''}>${icon('delete')} Delete job</button>` : ''}`)}</div></div>`);

        renderProgress(job);
        paint($('bl-detail-nav'), `<div class="mantis-tabs bl-detail-tabs" role="tablist" aria-label="Job results">${Object.entries(TABS).map(([id, label]) => `<button type="button" role="tab" data-bl-act="tab" data-tab-id="${id}" aria-selected="${id === state.tab}">${label}</button>`).join('')}</div>
            ${total > 1 && state.tab !== 'overview' ? `<label class="bl-inline bl-sample">Sample <select class="hd-input" id="bl-sample-picker">${job.samples.map((s, i) => `<option value="${i}" ${i === state.sample ? 'selected' : ''}>${esc(s.name)} (${statusOf(s)[0]})</option>`).join('')}</select></label>` : ''}`);
        const body = $('bl-body');
        body.dataset.tab = state.tab;
        ({ overview: renderOverview, report: renderReport, technical: renderTechnical, external: renderExternal, agentic: renderAgentic, deliverables: renderDeliverables, logs: renderLogs })[state.tab](job, sample, body);
    }

    const artifactCount = job => isActive(job) ? 0 : (artifacts(job).data?.files || []).length;

    function renderProgress(job, box = $('bl-progress'), index = state.sample) {
        if (!isActive(job)) { paint(box, ''); return; }
        if (!box.querySelector('[data-bar]')) { box.blHtml = null; box.innerHTML = '<div data-bar></div><div data-steps></div>'; }
        const p = job.progress || {}, multi = job.samples.length > 1, at = job.samples.findIndex(s => s.status === 'running');
        const percent = p.percent ?? (p.total > 1 ? 100 * p.current / p.total : null);
        showProgress(box.querySelector('[data-bar]'), {
            percent: job.status === 'running' ? percent : null,
            label: job.status === 'queued' ? 'Waiting to start' : job.status === 'cancelling' ? 'Stopping after the current step' : steps(job, Math.max(0, at)).find(s => s.is === 'running')?.label || job.current_stage || 'Working',
            detail: job.stage_message || '', meta: multi && at >= 0 ? `Sample ${at + 1} of ${job.samples.length}` : '',
        });
        paint(box.querySelector('[data-steps]'), stepsHtml(steps(job, index).filter(s => !['off', 'na'].includes(s.is))));
    }

    // ---- Overview ----
    const part = (title, body, note = '') => `<section class="bl-part"><h3>${title}${note ? ` <small>${note}</small>` : ''}</h3>${body}</section>`;
    const openFunction = (address, text) => `<button type="button" class="bl-link hd-mono" data-bl-act="function" data-address="${esc(address)}" title="Open in Binary Reversing">${esc(text)}</button>`;

    /** The first paragraphs of the summary in a report. */
    function summaryText(text) {
        const found = /^#{1,3}\s+[^\n]*\b(?:summary|overview)\b[^\n]*\n([\s\S]*?)(?=^#{1,3}\s|(?![\s\S]))/im.exec(text || '');
        const paragraphs = (found?.[1] || '').split(/\n\s*\n/).map(p => p.trim()).filter(p => p && !/^(?:[|>#]|```|[-*] )/.test(p));
        let out = '';
        for (const p of paragraphs) { if (out && out.length + p.length > 700) break; out += `${out ? '\n\n' : ''}${p}`; }
        return out.length > 1100 ? `${out.slice(0, 1100)}…` : out;
    }

    /** An attribution as strong as its evidence. The recorded values of an old report stay visible. */
    function attributionHtml(found) {
        if (!found?.has_attribution) return '';
        const name = found.attribution_hypothesis, says = found.attribution_confidence, kind = found.attribution_support;
        const recorded = `<details class="bl-recorded"><summary>What the saved report states</summary><p>“${esc(name)}”${says ? `, confidence ${esc(says)}` : ''}. The file was not changed.</p></details>`;
        if (kind === 'supported') return `<p><strong>${esc(name)}</strong> ${stateWord('warn', 'Candidate')}</p><p class="hd-muted">${esc(found.attribution_note)}${says ? ` The report states the confidence as ${esc(says.toLowerCase())}.` : ''} Shared tools and infrastructure can point to the wrong actor.</p>`;
        if (kind === 'ai') return `<p><strong>${esc(name)}</strong> ${stateWord('warn', 'Unverified AI statement')}</p><p class="hd-muted">${esc(found.attribution_note)}${says ? ` The report states the confidence as ${esc(says.toLowerCase())}.` : ''}</p>`;
        if (kind === 'unverified') return `<p><strong>Inconclusive</strong></p><p class="hd-muted">An older report names an actor or family without sufficient evidence. ${esc(found.attribution_note)}</p>${recorded}`;
        return `<p><strong>${name ? 'Inconclusive' : 'Unknown'}</strong></p><p class="hd-muted">${esc(found.attribution_note || 'The report names no candidate.')}</p>`;
    }

    function leadsHtml(data) {
        const ranked = (data.triage?.ranked_functions || []).slice(0, 5);
        const rows = ranked.length ? ranked.map(fn => [fn.address, fn.name, (fn.signals || []).map(s => s.detail || s.type).join('; ')])
            : (data.functions || []).filter(fn => fn.triage_score > 0).sort((a, b) => b.triage_score - a.triage_score).slice(0, 5).map(fn => [fn.address, fn.name, (fn.capabilities || []).join(', ')]);
        const texts = [...(data.triage?.network_indicators || []), ...(data.triage?.command_strings || []), ...(data.triage?.indicators || [])].map(x => typeof x === 'string' ? x : x.text || x.value || '').filter(Boolean);
        return `${rows.length ? `<table class="bl-plain"><tbody>${rows.map(([address, name, why]) => `<tr><td>${openFunction(address, name || address)}</td><td>${esc(why)}</td></tr>`).join('')}</tbody></table>` : ''}
            ${texts.length ? `<ul class="bl-texts">${[...new Set(texts)].slice(0, 5).map(text => `<li><code>${esc(text)}</code>${copyButton(text, 'text')}</li>`).join('')}</ul>` : ''}
            ${rows.length || texts.length ? '' : '<p class="hd-muted">The static analysis marked no function or text.</p>'}`;
    }

    function renderOverview(job, sample, body) {
        const report = reportOf(job), output = outputOf(job), ready = hasWorkspace(sample), on = isActive(job);
        const data = ready ? catalogs(job) : null, text = report?.md_path ? textFile(job, report.md_path) : null;
        const counts = sample.counts || {}, n = (key, list) => counts[key] ?? data?.data?.[list]?.length;
        const numbers = [['functions', n('functions', 'functions'), 'function'], ['strings', n('strings', 'strings'), 'string'], ['imports', n('imports', 'imports'), 'import'], ['variables', n('function_variables', 'variables'), 'variable']].filter(x => x[1]);
        const rows = steps(job), used = rows.filter(r => r.is === 'done').length, trouble = rows.filter(r => ['failed', 'none'].includes(r.is)).length;
        const summary = summaryText(text?.data), actor = attributionHtml(output);
        const next = [];
        if (report) next.push(['Read the analysis report', 'tab', 'data-tab-id="report"']);
        else if (ready && !on) next.push(['Write an analysis report from the saved workspace', 'write-report', '']);
        const lead = data?.data?.triage?.ranked_functions?.[0];
        if (lead) next.push([`Check ${lead.name || lead.address} in Binary Reversing`, 'function', `data-address="${esc(lead.address)}"`]);
        if (sample.sha256) next.push(['Search the SHA-256 in IOC Search', 'ioc', `data-value="${esc(sample.sha256)}"`]);
        next.push(['Run a static triage of the file', 'triage', '']);
        const problem = sample.status === 'failed' ? alertHtml('error', `<strong>The analysis of this sample failed.</strong> ${esc(sample.message || 'No reason was recorded.')} ${job.status === 'complete' ? '' : 'Resume tries it again.'}`, `${button('Show Log', '', 'tab', { data: 'data-tab-id="logs"' })}${/ida|ghidra|ilspy|licen[sc]e/i.test(sample.message || '') ? button('Engine Settings', '', 'setup') : ''}`)
            : sample.status === 'cancelled' ? alertHtml('', '<strong>This analysis was cancelled.</strong> Results that were already saved are kept.')
            : job.status === 'interrupted' ? alertHtml('warn', '<strong>MANTIS was restarted during this analysis.</strong> Resume continues it.')
            : sample.result?.status === 'skipped' ? alertHtml('', '<strong>This .NET file was skipped,</strong> because .NET was set to Skip.') : '';
        const size = sample.size ? formatBytes(sample.size) : '', bare = !ready && !on && !summary && !actor;
        const stepList = on ? '' : bare ? part('Analysis steps', stepsHtml(rows)) : `<details class="bl-fold"><summary><strong>Analysis steps</strong><span>${used} done${trouble ? `, ${trouble} with a problem` : ''}</span></summary>${stepsHtml(rows)}</details>`;
        paint(body, `${problem}
            ${job.samples.length > 1 ? part('Samples', `<div class="hd-table-wrap"><table class="hd-table bl-samples"><tbody>${job.samples.map((s, i) => `<tr ${i === state.sample ? 'aria-current="true"' : ''}><td><button type="button" class="bl-link" data-bl-act="sample" data-index="${i}">${esc(s.name)}</button></td><td>${esc(s.file_type || (isDotnet(s) ? '.NET assembly' : ''))}</td><td>${reportOf(job, i) ? 'Report' : hasWorkspace(s) ? 'Workspace' : ''}</td><td>${statusHtml(s)}</td></tr>`).join('')}</tbody></table></div>`) : ''}
            <div class="bl-overview"><div>
                ${ready ? part('Findings', data.data ? leadsHtml(data.data) : data.error ? failed('The findings could not be loaded', data) : loading('Loading findings'), 'What the code can do. Not proof that it is malicious.') : on ? part('Findings', '<p class="hd-muted">Findings appear when the workspace is exported.</p>') : ''}
                ${summary ? part('Report summary', `<div class="mantis-md">${markdown(summary)}</div><p>${button('Read Full Report', '', 'tab', { data: 'data-tab-id="report"' })}</p>`, 'Written by AI') : ''}
                ${actor ? part('Attribution', actor) : ''}${bare ? stepList : ''}
            </div><div>
                ${part('Sample', `<dl class="hd-meta-list bl-identity">${job.samples.length > 1 ? `<dt>Name</dt><dd>${esc(sample.name)}</dd>` : ''}${sample.file_type || isDotnet(sample) ? `<dt>Type</dt><dd>${esc(sample.file_type || '.NET assembly')}</dd>` : ''}${size ? `<dt>Size</dt><dd>${size}</dd>` : ''}
                    ${sample.sha256 ? `<dt>SHA-256</dt><dd class="bl-hash"><code title="${esc(sample.sha256)}">${esc(sample.sha256)}</code>${copyButton(sample.sha256, 'SHA-256')}</dd>` : ''}${sample.md5 ? `<dt>MD5</dt><dd class="bl-hash"><code>${esc(sample.md5)}</code>${copyButton(sample.md5, 'MD5')}</dd>` : ''}</dl>
                    ${numbers.length ? `<p class="bl-numbers">${numbers.map(([id, value, word]) => `<button type="button" class="bl-link" data-bl-act="tech" data-tech="${id}">${count(value, word)}</button>`).join('')}</p>` : ''}`)}
                ${on ? '' : part('Next steps', `<ul class="bl-next">${next.map(([label, act, attrs]) => `<li><button type="button" class="bl-link" data-bl-act="${act}" ${attrs}>${esc(label)}</button></li>`).join('')}</ul>`)}
                ${bare ? '' : stepList}
                ${(job.rejected || []).length ? `<details class="bl-fold"><summary><strong>Files not analyzed</strong><span>${job.rejected.length}</span></summary><ul class="bl-texts">${job.rejected.slice(0, 100).map(row => `<li><span><strong>${esc(String(row.path || '').split(/[\\/]/).pop())}</strong> ${esc(row.reason)}</span></li>`).join('')}</ul></details>` : ''}
            </div></div>`);
    }

    // ---- Analysis Report ----
    function renderReport(job, sample, body) {
        const report = reportOf(job), output = outputOf(job), extra = output?.attribution_report_path;
        const modes = [report?.md_path && ['reader', 'Report'], report?.is_html && ['original', report.md_path ? 'Original layout' : 'Report'], extra && ['attribution', 'Attribution lookup']].filter(Boolean);
        if (!modes.length || (!report && state.report !== 'attribution')) {
            const step = steps(job).find(s => s.key === 'report');
            if (isActive(job)) paint(body, stateHtml('empty', step.is === 'off' ? 'No report was requested' : 'The report is not ready', step.is === 'off' ? 'You can write one when the analysis has ended.' : 'It is written after the workspace is exported.'));
            else if (!hasWorkspace(sample)) paint(body, stateHtml('empty', 'No report', sample.status === 'complete' ? 'This analysis did not export a workspace, which a report needs.' : 'The analysis of this sample did not finish.'));
            else {
                const ai = aiState('bl-set');
                paint(body, stateHtml('empty', step.is === 'failed' ? 'The report could not be written' : 'No report yet', `${step.is === 'failed' && step.detail ? `${step.detail} ` : ''}MANTIS can write one from the saved workspace. The sample is not analyzed again.`,
                    ai.ok ? button(state.busy === 'report' ? 'Writing the Report' : 'Write Report', '', 'write-report', { primary: true, small: false, off: state.busy ? 'Please wait' : '' }) : `<span class="hd-muted">The AI provider cannot be used: ${esc(ai.note.toLowerCase())}.</span> ${button('Set Up AI', '', 'ai-setup')}`)
                    + (extra ? `<p class="bl-center">${button('Show Attribution Lookup', '', 'report-mode', { data: 'data-mode="attribution"' })}</p>` : ''));
            }
            return;
        }
        const mode = modes.some(m => m[0] === state.report) ? state.report : modes[0][0], path = mode === 'attribution' ? extra : report?.md_path;
        const link = (file, label) => file ? `<a class="sigma-btn-secondary hd-small" href="${fileUrl(job.job_id, file, true)}" download>${icon('download')} ${label}</a>` : '';
        const used = sample.result?.provider?.active;
        const text = mode === 'original' ? null : textFile(job, path);
        const doubtful = mode !== 'attribution' && ['unverified', 'ai'].includes(output?.attribution_support);
        const changed = paint(body, `<div class="bl-bar">${modes.length > 1 ? `<div class="mantis-tabs bl-sub" role="group" aria-label="Document">${modes.map(([id, label]) => `<button type="button" data-bl-act="report-mode" data-mode="${id}" aria-pressed="${id === mode}">${label}</button>`).join('')}</div>` : ''}<span class="bl-gap"></span>
                ${mode === 'attribution' ? link(extra, 'Markdown') : `${link(report.is_html ? report.path : '', 'HTML')}${link(report.pdf_path || (report.is_pdf ? report.path : ''), 'PDF')}${link(report.md_path, 'Markdown')}${hasWorkspace(sample) && !isActive(job) ? menuHtml(`<button type="button" data-bl-act="write-report" ${state.busy ? 'disabled' : ''}>${icon('refresh')} Write the report again</button>`) : ''}`}</div>
            ${mode === 'attribution' ? `<div class="bl-attribution">${attributionHtml(output)}</div>` : `<p class="hd-muted bl-note">Written by AI${used ? ` (${esc(used)})` : ''}${report.modified_at ? `, ${esc(formatDate(report.modified_at))}` : ''}. The sample was not executed. Check statements against the linked addresses.</p>`}
            ${doubtful ? alertHtml('warn', `<strong>Treat the attribution in this report as unverified.</strong> ${esc(output.attribution_note)}`) : ''}
            ${mode === 'original' ? `<iframe class="bl-report-frame" sandbox title="Analysis report of ${esc(sample.name)}" src="${fileUrl(job.job_id, report.path)}"></iframe>`
                : text.data != null ? `<div class="bl-reader"><nav class="bl-outline" aria-label="Report sections"></nav><article class="mantis-md">${markdown(text.data.replace(/^>\s*\[!\w+\]\s*\n/gm, ''), { breaks: mode === 'attribution' })}</article></div>` : text.error ? failed('The report could not be loaded', text) : loading('Loading the report')}`);
        const article = body.querySelector('article');
        if (changed && article) {
            const heads = [...article.querySelectorAll('h1, h2')].slice(article.querySelectorAll('h1').length === 1 ? 1 : 0);
            body.querySelector('.bl-outline').innerHTML = heads.length > 2 ? heads.map((h, i) => { h.id = `bl-h-${i}`; return `<button type="button" data-bl-act="jump" data-target="bl-h-${i}">${esc(h.textContent)}</button>`; }).join('') : '';
            article.blLinked = false;
        }
        if (article && !article.blLinked && hasWorkspace(sample)) { const data = catalogs(job).data; if (data) linkFunctions(article, data.functions || []); }
    }

    const hex = value => String(value || '').toLowerCase().replace(/^0x0*/, '0x');
    /** Addresses and function names of the report open the function. */
    function linkFunctions(article, functions) {
        article.blLinked = true;
        const known = new Map();
        for (const fn of functions) { const address = String(fn.address || fn.entry_point || ''); if (address) { known.set(hex(address), address); if (fn.name?.length > 3) known.set(fn.name, address); } }
        const link = (text, address) => { const el = document.createElement('button'); Object.assign(el, { type: 'button', className: 'bl-link hd-mono', textContent: text, title: 'Open in Binary Reversing' }); el.dataset.blAct = 'function'; el.dataset.address = address; return el; };
        let left = 400;
        article.querySelectorAll('code').forEach(code => {
            const text = code.textContent.trim(), address = known.get(text) || known.get(hex(text));
            if (address && left-- > 0 && !code.closest('pre, a')) code.replaceWith(link(text, address));
        });
        const walker = document.createTreeWalker(article, NodeFilter.SHOW_TEXT), nodes = [];
        while (walker.nextNode()) if (/0x[0-9a-f]{4,}/i.test(walker.currentNode.data) && !walker.currentNode.parentElement.closest('pre, code, a, button')) nodes.push(walker.currentNode);
        for (const node of nodes) {
            const parts = node.data.split(/\b(0x[0-9a-f]{4,})\b/i);
            if (!parts.some((text, i) => i % 2 && known.has(hex(text)))) continue;
            node.replaceWith(...parts.map((text, i) => i % 2 && known.has(hex(text)) && left-- > 0 ? link(text, known.get(hex(text))) : text));
        }
    }

    // ---- Technical Details ----
    function renderTechnical(job, sample, body) {
        const entry = hasWorkspace(sample) ? catalogs(job) : null, data = entry?.data;
        const triage = button('Static Triage', '', 'triage');
        if (!data) {
            paint(body, entry?.error ? failed('The details could not be loaded', entry) : entry ? loading('Loading technical details') : stateHtml('empty', 'No technical details', isActive(job) ? 'They appear when the workspace is exported.' : 'This sample has no exported workspace. A static triage of the file is still possible.', triage));
            return;
        }
        const totals = { functions: data.functions.length, variables: data.variables.length, strings: data.strings_total ?? data.strings?.length, imports: data.imports?.length };
        const kinds = { functions: [['', 'All functions'], ['flagged', 'Marked by the triage'], ['named', 'With a name'], ['unnamed', 'Without a name']], variables: [['', 'All variables'], ['argument', 'Arguments'], ['local', 'Local variables'], ['named', 'Renamed']],
            strings: [['', 'All strings'], ...[...new Set((data.strings || []).flatMap(x => x.categories))].sort().map(c => [c, c.replace(/_/g, ' ')])], imports: [['', 'All imports'], ...[...new Set((data.imports || []).flatMap(x => x.capabilities))].sort().map(c => [c, c.replace(/_/g, ' ')])] }[state.tech];
        paint(body, `<div class="bl-bar"><div class="mantis-tabs bl-sub" role="tablist" aria-label="Technical details">${Object.entries(TECH).map(([id, label]) => `<button type="button" role="tab" data-bl-act="tech" data-tech="${id}" aria-selected="${id === state.tech}">${label} <small>${Number(totals[id] || 0).toLocaleString()}</small></button>`).join('')}</div>
            <span class="bl-gap"></span>${triage}</div>
            <div class="bl-bar"><input type="search" class="hd-input" id="bl-tech-filter" placeholder="Search ${TECH[state.tech].toLowerCase()}" aria-label="Search ${TECH[state.tech].toLowerCase()}" autocomplete="off"><select class="hd-input" id="bl-tech-kind" aria-label="Filter">${kinds.map(([value, label]) => `<option value="${esc(value)}">${esc(label)}</option>`).join('')}</select><span class="hd-muted" id="bl-tech-count" role="status"></span></div>
            <div id="bl-tech-table"></div>`);
        if (!kinds.some(k => k[0] === state.kind)) state.kind = '';
        if ($('bl-tech-filter').value !== state.text) $('bl-tech-filter').value = state.text;
        $('bl-tech-kind').value = state.kind;
        renderTechTable(data);
    }

    function renderTechTable(data) {
        const words = state.text.trim().toLowerCase(), kind = state.kind, has = (...values) => !words || values.join(' ').toLowerCase().includes(words);
        const address = fn => String(fn.address || fn.entry_point || ''), auto = name => /^(?:sub|fun|nullsub|j_sub|loc)_/i.test(name || '');
        const tags = list => esc((list || []).map(x => x.replace(/_/g, ' ')).join(', '));
        const refs = list => (list || []).slice(0, 3).map(a => openFunction(a, a)).join(' ') + ((list || []).length > 3 ? ` <span class="hd-muted">+${list.length - 3}</span>` : '');
        const views = {
            functions: [['Function', 'Address', '#Size', 'Can do', 'Calls'], (data.functions || []).filter(f => has(f.name, f.original_name, address(f), (f.capabilities || []).join(' '), (f.imports_called || []).join(' ')) && (!kind || (kind === 'flagged' ? f.triage_score > 0 : kind === 'named' ? !auto(f.name) : auto(f.name)))),
                f => `<td>${openFunction(address(f), f.name || address(f))}${f.original_name && f.original_name !== f.name ? `<small class="hd-mono">${esc(f.original_name)}</small>` : ''}</td><td class="hd-mono">${esc(address(f))}</td><td class="bl-num">${f.size ? Number(f.size).toLocaleString() : ''}</td><td>${tags(f.capabilities)}</td><td class="hd-mono bl-wrap">${esc((f.imports_called || []).slice(0, 4).join(', '))}${(f.imports_called || []).length > 4 ? ` +${f.imports_called.length - 4}` : ''}</td>`],
            variables: [['Function', 'Variable', 'Type', 'Location', 'Role'], (data.variables || []).filter(v => has(v.function_name, v.name, v.type) && (!kind || (kind === 'argument' ? v.argument : kind === 'local' ? !v.argument : v.user_name))),
                v => `<td>${openFunction(v.function_address, v.function_name || v.function_address)}</td><td class="hd-mono">${esc(v.name || (v.count != null ? count(v.count, 'variable') : ''))}</td><td class="hd-mono">${esc(v.type)}</td><td class="hd-mono">${esc(v.location)}</td><td>${v.name ? v.argument ? 'Argument' : 'Local' : ''}${v.user_name ? ', renamed' : ''}</td>`],
            strings: [['Text', 'Kind', 'Used by', ''], (data.strings || []).filter(x => has(x.text, x.address) && (!kind || x.categories.includes(kind))),
                x => `<td class="hd-mono bl-wrap">${esc(x.text)}</td><td>${tags(x.categories)}</td><td>${refs(x.referenced_by)}</td><td>${copyButton(x.text, 'text')}</td>`],
            imports: [['Name', 'Library', 'Used for', 'Called by'], (data.imports || []).filter(x => has(x.name, x.module) && (!kind || x.capabilities.includes(kind))),
                x => `<td class="hd-mono">${esc(x.name)}</td><td class="hd-mono">${esc(x.module)}</td><td>${tags(x.capabilities)}</td><td>${refs(x.called_by)}</td>`],
        };
        const [heads, rows, cell] = views[state.tech], shown = rows.slice(0, state.limit), all = data[state.tech]?.length || 0;
        const partial = state.tech === 'strings' && data.strings_total > all ? ` of the first ${all.toLocaleString()} from ${data.strings_total.toLocaleString()}` : '';
        $('bl-tech-count').textContent = rows.length === all && !partial ? '' : `${rows.length.toLocaleString()} found${partial}`;
        paint($('bl-tech-table'), rows.length ? `<div class="hd-table-wrap" tabindex="0" role="region" aria-label="${TECH[state.tech]}"><table class="hd-table bl-tech is-${state.tech}"><thead><tr>${heads.map(h => `<th ${h.startsWith('#') ? 'class="bl-num"' : ''}>${h.replace('#', '')}</th>`).join('')}</tr></thead><tbody>${shown.map(row => `<tr>${cell(row)}</tr>`).join('')}</tbody></table></div>
            ${rows.length > shown.length ? `<p class="bl-center">${button(`Show ${Math.min(PAGE, rows.length - shown.length)} More`, '', 'more')} <span class="hd-muted">${shown.length.toLocaleString()} of ${rows.length.toLocaleString()}</span></p>` : ''}`
            : stateHtml(all ? 'search' : 'empty', all ? 'Nothing matches' : `No ${TECH[state.tech].toLowerCase()}`, all ? 'Change the search or the filter.' : 'The analysis recorded none for this sample.'));
    }

    // ---- External Intelligence ----
    const SOURCES = { vt: ['VirusTotal', ''], triage: ['Triage', 'Sample uploaded'], ktip_sandbox: ['Kaspersky Sandbox', 'Sample uploaded. Not given to AI'], ktip_similarity: ['Kaspersky Similarity', 'Sample uploaded. Not given to AI'], combined: ['Combined AI report', 'Without Kaspersky results'] };
    const SOURCE_STATE = { complete: ['Done', 'ok'], queued: ['Waiting', 'run'], running: ['Running', 'run'], failed: ['Failed', 'bad'], error: ['Failed', 'bad'], cancelled: ['Cancelled', 'idle'], skipped: ['Skipped', 'idle'] };
    function renderExternal(job, sample, body) {
        const boxes = sample.sandbox || {}, names = Object.keys(SOURCES).filter(id => boxes[id]), output = outputOf(job);
        const rows = names.map(id => {
            const item = boxes[id], [title, note] = SOURCES[id], [word, tone] = SOURCE_STATE[item.status] || [item.status, 'idle'];
            const related = (item.related_hashes || []).map(h => `<li><a class="hd-mono" href="?type=hash&amp;lookup=${encodeURIComponent(h)}" target="_blank" rel="noopener">${esc(h)}</a></li>`).join('');
            const archive = id === 'ktip_sandbox' && item.status === 'complete' && item.task_id && sandboxKey('tip') ? `<form class="bl-bar" data-bl-ktip="${esc(item.task_id)}"><select class="hd-input" name="kind" aria-label="Kind of file"><option value="drop_file">Dropped file</option><option value="transferred_file">Transferred file</option></select><input class="hd-input hd-mono" name="md5" required pattern="[A-Fa-f0-9]{32}" maxlength="32" placeholder="MD5 from the report" aria-label="MD5 from the report"><button type="submit" class="sigma-btn-secondary hd-small">${icon('download')} Protected ZIP</button></form>` : '';
            return `<tr ${id.startsWith('ktip_') ? 'data-ai-withheld' : ''}><td><strong>${title}</strong>${note ? `<small>${note}</small>` : ''}</td><td>${stateWord(tone, word)}</td><td class="bl-wrap">${esc(item.message || '')}${related ? `<ul class="bl-texts">${related}</ul>` : ''}${archive}</td><td>${item.report_path ? `<a class="sigma-btn-secondary hd-small" target="_blank" rel="noopener" href="${fileUrl(job.job_id, item.report_path)}">${icon('open_in_new')} ${id === 'combined' ? 'Report' : 'Raw data'}</a>` : ''}</td></tr>`;
        }).join('');
        const step = steps(job).find(s => s.key === 'attribution');
        paint(body, `${rows ? part('Services', `<div class="hd-table-wrap"><table class="hd-table"><thead><tr><th>Service</th><th>State</th><th>Result</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`) : part('Services', '<p class="hd-muted">No external service was selected. The sample was not uploaded.</p>')}
            ${part('Threat attribution', output?.has_attribution ? `${attributionHtml(output)}${output.attribution_report_path ? `<p>${button('Read the Lookup', '', 'report-mode', { data: 'data-mode="attribution"' })}</p>` : ''}` : `<p class="hd-muted">${step.is === 'off' ? 'The lookup was not selected.' : `${STEP[step.is][0]}.`}</p>`)}
            ${sample.sha256 ? part('Look up this sample', `<p>${button('Search SHA-256 in IOC Search', 'search', 'ioc', { data: `data-value="${esc(sample.sha256)}"` })}</p>`) + '<section class="bl-part" data-bl-enterprise hidden></section>' : ''}`);
        // Commercial providers get only the hash, and only after a click. The sample is not uploaded.
        const slot = body.querySelector('[data-bl-enterprise]');
        if (slot && !slot.enxMount) window.EnterpriseIntel?.mount(slot, { kind: 'file', name: sample.sha256 });
    }

    // ---- Deliverables ----
    const GROUPS = [['reports', 'Analysis reports'], ['databases', 'Databases and projects'], ['workspace', 'Decompiled code and workspace'], ['exports', 'Technical exports'], ['support', 'Logs and supporting files']];
    const FILES = { 'report.html': 'Analysis report, HTML', 'report.pdf': 'Analysis report, PDF', 'report.md': 'Analysis report, Markdown', 'threat_attribution_result.md': 'Attribution lookup', 'analyzed.i64': 'IDA database after the analysis', 'analyzed.idb': 'IDA database after the analysis', 'original.i64': 'IDA database before renaming', 'original.idb': 'IDA database before renaming', 'agents.md': 'Instructions for coding agents',
        'functions.json': 'Functions', 'strings.json': 'Strings', 'imports.json': 'Imports', 'triage_indicators.json': 'Triage findings', 'sample.json': 'File properties', 'function_variables.json': 'Variables', 'ida.log': 'IDA log', 'ghidra.log': 'Ghidra log', 'result.json': 'Result record' };
    function groupOf(path) {
        const p = path.toLowerCase(), name = p.split('/').pop();
        if (p.startsWith('sandbox_evidence/') || /\.log$/.test(p) || /(^|\/)logs?\//.test(p)) return 'support';
        if (/\.(idb|i64|gpr|gzf|gbf|id[0-2]|nam|til)$/.test(p) || /\.rep\//.test(p)) return 'databases';
        if (/\.(yar|yara|rules|csv|dot|svg)$/.test(p) || /\/catalog\//.test(p)) return 'exports';
        if (/workspace\//.test(p)) return 'workspace';
        if (/\.(html?|pdf|md)$/.test(p)) return 'reports';
        return /\.json$/.test(name) ? 'support' : 'workspace';
    }
    /** The optional interpretation by Hermes. The component keeps its own state for each sample. */
    function renderAgentic(job, sample, body) {
        if (isActive(job)) { paint(body, stateHtml('empty', 'The analysis is still running', 'An agentic analysis can use its results when the job has ended.')); return; }
        paint(body, `<div data-sample="${state.sample}"></div>`);
        window.AgenticAnalysis?.mount(body.firstElementChild, 'malware_analysis', { job_id: job.job_id, sample_index: state.sample });
    }

    function renderDeliverables(job, sample, body) {
        if (isActive(job)) return paint(body, stateHtml('empty', 'Files are listed when the analysis ends'));
        const entry = artifacts(job);
        if (!entry.data) return paint(body, entry.error ? (/not available/i.test(entry.error) ? stateHtml('empty', 'No files', 'This job wrote no output.') : failed('The files could not be loaded', entry)) : loading('Loading files'));
        // The folder of a sample ends with the start of its SHA-256. Files outside of all sample folders belong to the job.
        const mine = s => path => { const [first, second] = path.split('/'); return !!s.sha256 && (first.toLowerCase().endsWith(`-${s.sha256.slice(0, 12)}`) || (first === 'sandbox_evidence' && second?.toLowerCase() === s.sha256)); };
        const others = job.samples.filter(s => s !== sample).map(mine), files = entry.data.files.filter(f => mine(sample)(f.path) || !others.some(is => is(f.path)));
        const html = GROUPS.map(([id, title]) => {
            const rows = files.filter(f => groupOf(f.path) === id);
            if (!rows.length) return '';
            const rank = f => FILES[f.name.toLowerCase()] ? 0 : /\.(c|cs|asm|md)$/i.test(f.name) ? 1 : 2, sorted = rows.sort((a, b) => rank(a) - rank(b)), open = state.groups.has(id), shown = open ? sorted.slice(0, 1000) : sorted.slice(0, 6);
            return part(title, `<div class="hd-table-wrap"><table class="hd-table bl-deliver"><tbody>${shown.map(f => { const view = /\.(html?|pdf|md|json|txt|log|c|cs|yar)$/i.test(f.name), short = f.path.split('/').slice(1).join('/') || f.path, known = FILES[f.name.toLowerCase()];
                return `<tr><td><strong>${esc(known || f.name)}</strong><small class="hd-mono" title="${esc(f.path)}">${esc(short)}</small></td><td class="bl-num">${formatBytes(f.size)}</td><td><span class="bl-row-actions">${view ? `<a class="bl-icon-btn" target="_blank" rel="noopener" href="${fileUrl(job.job_id, f.path)}" title="Open" aria-label="Open ${esc(f.name)}">${icon('open_in_new')}</a>` : ''}<a class="bl-icon-btn" href="${fileUrl(job.job_id, f.path, true)}" download title="Download" aria-label="Download ${esc(f.name)}">${icon('download')}</a></span></td></tr>`; }).join('')}</tbody></table></div>
                ${rows.length > 6 ? `<p>${button(open ? 'Show Fewer' : `Show All ${rows.length.toLocaleString()}`, '', 'group', { data: `data-group="${id}"` })}${open && rows.length > 1000 ? ' <span class="hd-muted">The first 1,000 are listed. The ZIP has all.</span>' : ''}</p>` : ''}`, count(rows.length, 'file'));
        }).join('');
        paint(body, html ? `<div class="bl-bar"><span class="hd-muted">${count(files.length, 'file')}, ${formatBytes(files.reduce((sum, f) => sum + f.size, 0))}${job.samples.length > 1 ? ' for this sample' : ''}</span><span class="bl-gap"></span>${button(job.samples.length > 1 ? 'Download Whole Job as ZIP' : 'Download All as ZIP', 'folder_zip', 'zip')}</div>${html}`
            : stateHtml('empty', 'No files for this sample', sample.status === 'complete' ? '' : 'Its analysis did not finish.'));
    }

    // ---- Execution Logs ----
    const EVENTS = { sample_started: 'Started', sample_stage: 'Step', sample_status: 'Status', sample_finished: 'Finished', batch_finished: 'Job ended', log: 'Message', progress: 'Progress', adapter_error: 'Error', interrupted: 'Interrupted', resume_requested: 'Resumed', omni_event: 'Engine', genesect_event: 'Engine' };
    /** Messages of graphical IDA plugins, which do not run without a window. */
    const NOISE = /pyside6 can only be used|qtwidgets' is not defined|_verify_prerequisites\(\)|(?:from|import) (?:pyqt5|pyside6)|rikugan_plugin\.py|apply_callee_type_ex\.py|comida\.py|auto_re\.py|findfuncmain\.py|OMNI_EVENT/i;
    function renderLogs(job, sample, body) {
        const events = state.log === 'events', entry = events ? null : engineLog(job);
        paint(body, `<div class="bl-bar"><div class="mantis-tabs bl-sub" role="tablist" aria-label="Logs"><button type="button" role="tab" data-bl-act="log" data-log="engine" aria-selected="${!events}">Engine log</button><button type="button" role="tab" data-bl-act="log" data-log="events" aria-selected="${events}">Job events</button></div>
            <input type="search" class="hd-input" id="bl-log-filter" placeholder="Filter lines" aria-label="Filter lines" autocomplete="off">${events ? '' : `<label class="bl-check"><input type="checkbox" id="bl-log-noise"> Hide plugin messages</label>`}
            ${isActive(job) ? '<label class="bl-check"><input type="checkbox" id="bl-log-follow"> Follow</label>' : ''}<span class="bl-gap"></span><span class="hd-muted" id="bl-log-count"></span>
            <button type="button" class="bl-icon-btn" data-bl-act="copy-log" title="Copy the shown lines" aria-label="Copy the shown lines">${icon('content_copy')}</button><button type="button" class="bl-icon-btn" data-bl-act="refresh-log" title="Refresh" aria-label="Refresh">${icon('refresh')}</button></div>
            <pre class="bl-log dark-scroll" id="bl-log" tabindex="0"></pre>`);
        if ($('bl-log-noise')) $('bl-log-noise').checked = state.noise;
        if ($('bl-log-follow')) $('bl-log-follow').checked = state.follow;
        const words = $('bl-log-filter').value.trim().toLowerCase();
        const all = events ? (job.events || []).filter(e => (e.index ?? state.sample) === state.sample).map(e => `${formatDate(e.time)}  ${EVENTS[e.kind] || e.kind}  ${e.message || e.stage || e.status || e.line || ''}`) : String(entry.data?.content || '').split(/\r?\n/);
        const lines = all.filter(line => (events || !state.noise || !NOISE.test(line)) && (!words || line.toLowerCase().includes(words)));
        const log = $('bl-log'), empty = events || entry.data ? (all.some(Boolean) ? 'No line matches.' : 'Nothing was logged.') : entry.error ? `The log could not be loaded: ${entry.error}` : 'Loading the log';
        const text = lines.join('\n') || empty;
        if (log.textContent !== text) { log.textContent = text; if (isActive(job) && state.follow) log.scrollTop = log.scrollHeight; }
        $('bl-log-count').textContent = `${count(lines.filter(Boolean).length, 'line')}${entry?.data?.truncated ? ', end of a longer log' : ''}`;
    }

    // ---- Engine Settings ----
    function buildSettings() {
        const pane = paneOf('settings'), s = state.settings;
        const open = [...pane.querySelectorAll('details[open]')].map(el => el.id);
        const line = (label, hint, control, note = '') => `<div class="bl-line"><div><strong>${label}</strong>${hint ? `<small>${hint}</small>` : ''}</div><div class="bl-line-control">${control}</div><div class="bl-line-state">${note}</div></div>`;
        const engineState = id => { const found = (s.engines || []).find(row => row.id === id), [tone, text] = window.MantisEngineStates[found?.state || 'not_configured']; return stateWord({ 'is-ready': 'ok', 'is-error': 'bad', 'is-warn': 'warn' }[tone] || 'idle', text); };
        pane.innerHTML = `<form id="bl-settings" class="bl-panel" novalidate>
            ${section('Engines', '', `${line('Default engine', 'For native code', `<select class="hd-input" id="bl-set-disassembler"><option value="ida">IDA Pro</option><option value="ghidra">Ghidra</option><option value="auto">Automatic: IDA Pro, else Ghidra</option></select>`)}
                <ul class="bl-engine-list">${[['ida', 'IDA Pro'], ['ghidra', 'Ghidra'], ['ilspycmd', 'ILSpyCmd'], ['goresym', 'GoReSym']].map(([id, name]) => `<li><strong>${name}</strong>${engineState(id)}</li>`).join('')}</ul>
                <p class="hd-muted bl-after">${isAdmin() ? '<button type="button" class="bl-link" data-bl-act="tools">Open Analysis Tools</button> to install, connect or verify engines.' : 'An administrator installs and connects engines.'}</p>`)}
            ${section('Execution', '', `${line('Parallel AI requests', '1 to 16. IDA uses up to 8', `<input class="hd-input" id="bl-set-workers" type="number" min="1" max="16" value="${esc(s.workers)}" aria-label="Parallel AI requests">`)}
                ${line('Token budget', 'Per job. 0 means no limit', `<input class="hd-input" id="bl-set-budget" type="number" min="0" step="1000" value="${esc(s.token_budget)}" aria-label="Token budget">`)}`)}
            ${optionSections('bl-set')}
            <div class="bl-save"><span id="bl-settings-note" class="hd-muted" role="status"></span>${button('Discard', '', 'discard', { small: false })}<button class="sigma-btn-primary" type="submit" id="bl-save">Save Settings</button></div></form>`;
        $('bl-set-disassembler').value = ['ida', 'ghidra', 'auto'].includes(s.disassembler) ? s.disassembler : 'ida';
        open.forEach(id => { if ($(id)) $(id).open = true; });
        mountAi('bl-set');
        syncOptions('bl-set');
        setDirty(false);
    }

    function setDirty(on) {
        state.dirty = on;
        const note = $('bl-settings-note');
        if (!note) return;
        note.textContent = on ? 'Unsaved changes' : '';
        document.querySelector('#bl-settings [data-bl-act="discard"]').hidden = !on;
    }

    async function saveSettings() {
        for (const [id, text] of [['bl-set-workers', 'Parallel AI requests must be a whole number from 1 to 16.'], ['bl-set-budget', 'The token budget must be 0 or more.']]) {
            const el = $(id);
            if (el.value === '' || !Number.isInteger(Number(el.value)) || Number(el.value) < Number(el.min) || (el.max && Number(el.value) > Number(el.max))) { el.focus(); return toast(text, 'error'); }
        }
        const save = $('bl-save');
        save.disabled = true;
        try {
            useSettings(await post('/api/binary-lab/settings', { ...readOptions('bl-set', true), disassembler: $('bl-set-disassembler').value, workers: Number($('bl-set-workers').value), token_budget: Number($('bl-set-budget').value) }));
            state.engine = '';
            buildSettings();
            buildRunOptions();
            window.MantisAIGate?.refresh?.();
            toast('Settings saved.', 'success');
        } catch (error) { toast(error.message, 'error'); } finally { if ($('bl-save')) $('bl-save').disabled = false; }
    }

    /** Reads engines and settings again. Unsaved changes in the page stay. */
    async function reloadSettings() {
        try { useSettings(await request('/api/binary-lab/settings')); } catch (_) { return; }
        if (!$('bl-settings')) return;
        if (state.dirty) controllers['bl-set']?.update(state.settings); else buildSettings();
        if (state.touched) { controllers['bl-run']?.update(state.settings); syncNew(); } else buildRunOptions();
    }

    // ---- Reading jobs ----
    async function refreshJobs(again = false) {
        const ticket = ++listRequest, wanted = state.job;
        try {
            const [list, one] = await Promise.all([request('/api/binary-lab/jobs?limit=100'), wanted ? request(jobUrl(wanted)).catch(() => null) : null]);
            if (ticket !== listRequest) return;
            const known = new Map(state.jobs.map(job => [job.job_id, job]));
            // The history has no events and no reports. Keep the ones that were read.
            state.jobs = (list.jobs || []).map(job => ({ ...(known.get(job.job_id) || {}), ...job }));
            if (one) { const at = state.jobs.findIndex(job => job.job_id === wanted); if (at >= 0) state.jobs[at] = one; else state.jobs.push(one); }
            if (!state.jobs.some(job => job.job_id === state.job)) { state.job = state.jobs[0]?.job_id || ''; state.sample = 0; if (state.job) loadJob(state.job); }
            if (state.view !== 'jobs') return renderCount();
            const job = current();
            if (job && state.job === wanted && (again || isActive(job))) {
                if (state.tab === 'logs' && state.log === 'engine') engineLog(job, true);
                if (again) { if (hasWorkspace(sampleOf(job))) catalogs(job, true); }
            }
            renderJobs();
        } catch (error) { if (again) toast(`The jobs could not be loaded: ${error.message}`, 'error'); }
    }

    async function loadJob(id) {
        try {
            const job = await request(jobUrl(id)), at = state.jobs.findIndex(row => row.job_id === id);
            if (at >= 0) state.jobs[at] = job; else state.jobs.unshift(job);
            if (state.view === 'jobs') renderJobs();
            return job;
        } catch (error) { toast(error.message, 'error'); return null; }
    }

    function openJob(id, sample = 0, tab = 'overview') {
        if (state.job !== id || state.sample !== sample) resetViews();
        Object.assign(state, { job: id, sample, tab, open: true });
        show('jobs');
        loadJob(id);
    }
    const resetViews = () => Object.assign(state, { text: '', kind: '', limit: PAGE, groups: new Set(), report: 'reader' });
    function change(values) { Object.assign(state, values); renderDetail(); }

    // ---- Add to Case ----
    /** One dialog for the sample, its evidence and its indicators. Everything keeps the job and the sample it comes from. */
    window.addAnalysisToCase = async (jobId, index) => {
        const T = window.CaseTools;
        try {
            const [found, evidence] = await Promise.all([T.api(`/analysis/${encodeURIComponent(jobId)}/${index}`), request(jobUrl(jobId, `/case/preview?sample_index=${index}`)).catch(() => ({ observations: [] }))]);
            const indicators = found.indicators || [], listed = new Set(indicators.map(i => i.value));
            const facts = evidence.observations.map((item, at) => ({ item, at })).filter(x => x.item.type !== 'sample' && !listed.has(x.item.value)).slice(0, 50);
            const items = [
                ...indicators.map(i => ({ ...T.iocItem(i.value, `${T.TYPES[i.type] || i.type || 'Indicator'}, not verified`, { type: i.type || 'auto', description: `Found by static analysis of ${found.sha256}` }), checked: false })),
                ...facts.map(({ item, at }) => ({ part: 'selected', label: `${item.type}: ${item.value}`, detail: item.statement, data: at, checked: false })),
            ];
            T.addToCase({ open: 'samples', items, extra: { analysis: { job_id: jobId, sample_index: index } },
                summary: `<p><strong>${esc(found.name || 'Sample')}</strong> <span class="hd-mono cm-break">${esc(found.sha256 || '')}</span></p>`,
                notice: `The case gets a reference to this sample and its analysis. The files stay here.${items.length ? ` Select what else to add.${found.indicator_total > indicators.length ? ` The first ${indicators.length} of ${found.indicator_total} indicators are listed.` : ''}` : ''}`,
                send: ({ selected, analysis, ...body }) => T.api('/add', 'POST', { ...body, analysis: { ...analysis, evidence_indexes: selected || [] } }) });
        } catch (error) { toast(error.message, 'error'); }
    };

    // ---- Actions ----
    async function pick(input, url) {
        try { const found = await request(`${url}${url.includes('?') ? '&' : '?'}initial=${encodeURIComponent(input.value || '')}`); if (!found.cancelled && found.path) { input.value = found.path; input.dispatchEvent(new Event('input', { bubbles: true })); } }
        catch (error) { toast(error.message || 'The selection failed.', 'error'); }
    }
    async function whileBusy(el, work) { el.disabled = true; try { await work(); } catch (error) { toast(error.message, 'error'); } finally { if (el.isConnected) el.disabled = false; } }
    const download = url => { const link = Object.assign(document.createElement('a'), { href: url, download: '' }); document.body.append(link); link.click(); link.remove(); };
    const untick = ids => ids.forEach(id => { const el = $(id); if (el) { el.checked = false; if (el.disabled) el.dataset.own = ''; } });

    const actions = {
        // New Analysis
        start: startAnalysis,
        setup: () => window.openSettingsSection?.('analysis-tools'),
        'dotnet-on': () => { $('bl-run-dotnet').value = 'decompile'; syncNew(); },
        'ai-off': () => { untick(['analyze', 'rename-functions', 'rename-variables', 'autonomous'].map(n => `bl-run-${n}`)); syncNew(); },
        'ai-setup': () => window.openSettingsSection?.('ai'),
        'ai-change': d => { const box = $(`${d.prefix}-ai-provider-mount`); box.hidden = !box.hidden; syncOptions(d.prefix); },
        // Jobs
        'go-new': () => show('new'),
        refresh: (d, el) => whileBusy(el, () => refreshJobs(true)),
        'open-job': d => { if (state.job !== d.jobId) resetViews(); state.back = null; openJob(d.jobId, state.job === d.jobId ? state.sample : 0, state.job === d.jobId ? state.tab : 'overview'); },
        list: () => { state.open = false; renderJobs(); },
        back: () => { const back = state.back; state.back = null; back?.go(); renderJobs(); },
        tab: d => change({ tab: d.tabId }),
        sample: d => { resetViews(); change({ sample: Number(d.index) }); },
        tech: d => { state.tab = 'technical'; change({ tech: d.tech, text: '', kind: '', limit: PAGE }); },
        more: () => { state.limit += PAGE; renderDetail(); },
        group: d => { if (!state.groups.delete(d.group)) state.groups.add(d.group); renderDetail(); },
        log: d => change({ log: d.log }),
        'report-mode': d => { state.tab = 'report'; change({ report: d.mode }); },
        jump: d => $(d.target)?.scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' }),
        reload: () => { forget(state.job); renderDetail(); },
        copy: async d => { const ok = await copyText(d.value); toast(ok ? `Copied ${d.what}.` : `The ${d.what} could not be copied.`, ok ? 'success' : 'error'); },
        'copy-log': async () => { const ok = await copyText($('bl-log').textContent); toast(ok ? 'Copied the log.' : 'The log could not be copied.', ok ? 'success' : 'error'); },
        'refresh-log': (d, el) => whileBusy(el, async () => { if (state.log === 'events') await loadJob(state.job); else engineLog(current(), true); }),
        function: d => window.openBinaryReversingEvidence({ jobId: state.job, sampleIndex: state.sample, address: d.address, back: { label: 'Back to Malware Analysis', go: () => document.querySelector('.nav-item[data-tab="binary-lab"]')?.click() } }),
        triage: () => window.StaticTriage.open(jobUrl(state.job, `/triage?sample_index=${state.sample}`), sampleOf(current())?.name || 'Sample'),
        ioc: d => window.open(`?type=hash&lookup=${encodeURIComponent(d.value)}`, '_blank', 'noopener'),
        case: (d, el) => whileBusy(el, () => window.addAnalysisToCase(state.job, state.sample)),
        zip: () => download(`${API_BASE}${jobUrl(state.job, '/download')}`),
        cancel: async (d, el) => {
            if (!await window.mantisConfirm(stopQuestion)) return;
            await whileBusy(el, () => post(jobUrl(state.job, '/cancel')));
            refreshJobs();
        },
        resume: (d, el) => whileBusy(el, async () => { const id = state.job; await post(jobUrl(id, '/resume')); forget(id); await refreshJobs(); toast('Analysis resumed.', 'success'); }),
        delete: async () => {
            const job = current();
            try { if (!job || !await deleteJob(job)) return; } catch (error) { toast(error.message, 'error'); }
            refreshJobs();
        },
        'write-report': async () => {
            const id = state.job, index = state.sample, ai = aiState('bl-set');
            if (!ai.ok) { toast(`The AI provider cannot be used: ${ai.note.toLowerCase()}.`, 'error'); return; }
            if (state.busy) return;
            if (!await window.mantisConfirm({ title: 'Write the report with AI?', message: `Excerpts of the saved workspace are sent to ${ai.label || 'the AI provider'}. This uses tokens and can take several minutes.${reportOf(current()) ? ' The new report replaces the current one.' : ''}`, confirmText: 'Write Report' })) return;
            state.busy = 'report';
            renderDetail();
            try {
                const job = await post(jobUrl(id, `/samples/${index}/report`));
                forget(id);
                state.jobs = state.jobs.map(row => row.job_id === id ? job : row);
                toast('The report is ready.', 'success');
            } catch (error) { toast(error.message, 'error'); }
            state.busy = '';
            renderDetail();
        },
        // Settings
        tools: () => window.openSettingsSection?.('analysis-tools'),
        discard: () => { buildSettings(); toast('Changes discarded.'); },
    };

    // ---- Events ----
    function listen() {
        const pane = $('binary-lab-pane');
        if (!pane || pane.blListening) return;
        pane.blListening = true;
        pane.addEventListener('click', event => {
            const view = event.target.closest('[data-bl-view]');
            if (view) { state.open = false; show(view.dataset.blView); if (state.view === 'jobs') refreshJobs(); return; }
            const el = event.target.closest('[data-bl-act]');
            if (el && !el.disabled) actions[el.dataset.blAct]?.(el.dataset, el);
            else if (event.target.closest('[id$="-ai-provider-mount"]')) setTimeout(followOptions);
        });
        const followOptions = () => { syncOptions('bl-set'); syncNew(); };
        const edited = event => {
            const el = event.target;
            if (el.id === 'bl-job-filter') { state.jobFilter = el.value; renderList(); }
            else if (el.id === 'bl-tech-filter' || el.id === 'bl-tech-kind') { state[el.id === 'bl-tech-filter' ? 'text' : 'kind'] = el.value; state.limit = PAGE; renderDetail(); }
            else if (el.id === 'bl-log-noise' || el.id === 'bl-log-follow') { state[el.id.slice(7)] = el.checked; renderDetail(); }
            else if (el.id === 'bl-log-filter') renderDetail();
            else if (el.id === 'bl-sample-picker') { if (event.type === 'change') actions.sample({ index: el.value }); }
            else if (el.closest('#bl-settings')) { setDirty(true); syncOptions('bl-set'); }
            else if (el.closest('.bl-new')) { if (el.name === 'bl-run-engine') state.engine = el.value; if (el.closest('#bl-run-options')) state.touched = true; syncNew(); }
        };
        pane.addEventListener('input', edited);
        pane.addEventListener('change', edited);
        pane.addEventListener('submit', event => {
            event.preventDefault();
            if (event.target.id === 'bl-settings') saveSettings();
            else if (event.target.dataset.blKtip) kasperskyArchive(event.target);
        });
        window.MantisAIGate?.onChange(() => { if (state.loaded) followOptions(); });
    }

    async function kasperskyArchive(form) {
        const key = sandboxKey('tip'), md5 = form.elements.md5.value.trim();
        if (!key) return toast(window.MantisApiKeysUI.keyState('tip', { browserOnly: true }).text, 'warning');
        await whileBusy(form.querySelector('button'), async () => {
            const response = await fetch(`${API_BASE}/api/ktip/sandbox/${[form.dataset.blKtip, form.elements.kind.value, md5].map(encodeURIComponent).join('/')}`, { headers: { 'x-tip-key': key } });
            if (!response.ok) throw new Error((await response.json().catch(() => ({}))).detail || 'The archive could not be downloaded.');
            const url = URL.createObjectURL(await response.blob()), link = Object.assign(document.createElement('a'), { href: url, download: `${md5}.zip` });
            document.body.append(link); link.click(); link.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
            toast('Archive downloaded. Password: infected');
        });
    }

    async function load() {
        shell();
        listen();
        try {
            const [settings, jobs] = await Promise.all([request('/api/binary-lab/settings'), request('/api/binary-lab/jobs?limit=100')]);
            const early = state.jobs;
            useSettings(settings);
            Object.assign(state, { jobs: jobs.jobs || [], loaded: true });
            early.forEach(job => { const at = state.jobs.findIndex(row => row.job_id === job.job_id); if (at >= 0) state.jobs[at] = job; else state.jobs.unshift(job); });
            if (!state.job && state.jobs.length) state.job = state.jobs[0].job_id;
            build();
            if (state.pendingPath) { usePath(state.pendingPath); }
            if (state.job) loadJob(state.job);
        } catch (error) { paint($('bl-content'), stateHtml('error', 'Malware Analysis could not be loaded', error.message, '<button type="button" class="sigma-btn-secondary" data-bl-act="load">Try Again</button>')); }
    }
    actions.load = load;

    function usePath(path) {
        state.pendingPath = '';
        picker.usePath(path);
        show('new');
    }

    /** Opens the page. Without a view it shows what was open before. */
    window.openBinaryLab = function (view) {
        if (view) state.view = view;
        if (!state.loaded) { if (!$('bl-content') || $('bl-content').querySelector('[data-bl-act="load"]')) load(); }
        else { show(state.view); reloadSettings(); refreshJobs(); }
        clearInterval(poller);
        poller = setInterval(async () => {
            const pane = $('binary-lab-pane');
            if (polling || document.hidden || !pane?.getClientRects().length || !state.jobs.some(job => isActive(job) || reportRunning(job))) return;
            // A newer question drops the answer of an older one, so a slow server must not be asked again before it answers.
            polling = true;
            await refreshJobs();
            polling = false;
        }, 2500);
    };

    /** Opens one job, for example from a case. `back` ({ label, go }) adds a button that returns there. */
    window.openBinaryLabJob = async (jobId, sampleIndex, back = null, tab = 'overview') => {
        if (!state.jobs.some(job => job.job_id === jobId)) {
            try { state.jobs.unshift(await request(jobUrl(jobId))); } catch (error) { toast(error.message, 'error'); return; }
        }
        const sample = Number.isInteger(sampleIndex) ? sampleIndex : state.job === jobId ? state.sample : 0;
        if (back || state.job !== jobId || state.sample !== sample) { resetViews(); state.tab = tab; }
        Object.assign(state, { job: jobId, sample, back, open: true });
        window.openBinaryLab('jobs');
    };

    /** Settings and engine states, for a page that opens before this one. */
    async function readSettings() { useSettings(await request('/api/binary-lab/settings')); }
    async function deleteJob(job) {
        const more = jobMore(job);
        if (!await window.mantisConfirm({ title: 'Delete the job?', message: `This deletes the analysis, all its files and its notes${more ? `, for all ${job.samples.length} samples` : ''}. It cannot be undone.`, details: `${jobName(job)}${more ? ` and ${count(more, 'more sample')}` : ''} (${job.job_id})`, confirmText: 'Delete Job', danger: true, icon: 'delete' })) return false;
        await request(jobUrl(job.job_id), { method: 'DELETE' });
        forget(job.job_id);
        state.jobs = state.jobs.filter(row => row.job_id !== job.job_id);
        if (state.job === job.job_id) Object.assign(state, { job: state.jobs[0]?.job_id || '', sample: 0, tab: 'overview', open: false });
        toast('Job deleted.', 'success');
        return true;
    }
    const stopQuestion = { title: 'Stop the analysis?', message: 'The current step ends first. Results that were already saved are kept.', confirmText: 'Stop Analysis' };

    window.BinaryLab = {
        /** What the Reverse Engineering Utilities share with this page. */
        parts: { request, post, jobUrl, paint, button, copyButton, stateWord, alertHtml, option, section, count, samplePicker, enginesHtml, engineReady, readiness, defaultEngine: () => runEngine(true), aiState, whileBusy, download,
            isActive, isDotnet, hasWorkspace, statusHtml, statusOf, engineName, jobName, jobMore, jobDate, shortDate, renderProgress, steps, isAdmin, readSettings, deleteJob, stopQuestion, settings: () => state.settings },
        openJob: jobId => window.openBinaryLabJob(jobId),
        /** Another page selected a file on the host. It is not started. */
        useHostPath(path) { state.view = 'new'; if (state.loaded) usePath(path); else state.pendingPath = path; },
    };

    /** Another person signed in: drop what the last one loaded. */
    document.addEventListener('mantis:user-changed', () => {
        Object.assign(state, fresh());
        cache.clear();
        picker.files = [];
        const pane = $('binary-lab-pane');
        if (pane?.getClientRects().length && $('bl-content')) load();
        else if (pane) pane.innerHTML = '';
    });
    window.addEventListener('analysis-tools-changed', () => { if (state.loaded) reloadSettings(); });
})();

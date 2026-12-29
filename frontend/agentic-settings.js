/**
 * Settings, Agentic AI: the optional connection to a Hermes Agent that the user installed.
 * MANTIS works without it. The provider of the model and its key are set in Hermes. The only secret here is the key of a Hermes API server,
 * which goes to the encrypted store of MANTIS and never comes back.
 */
(() => {
    const root = document.getElementById('settings-agentic-ai-mount');
    if (!root) return;
    const { escapeHtml: esc, icon, getJson, formatDate, copyText, stateHtml, showProgress, openModal } = window.MantisUtils;
    const API = '/api/agentic/hermes';
    const PROJECT = 'https://github.com/NousResearch/hermes-agent';
    const ACTIVE = ['queued', 'running', 'cancelling'];
    const STAGES = { queued: 'Waiting for its turn', starting: 'Starting Hermes', started: 'Waiting for the model', answering: 'Receiving the answer', checking: 'Checking the answer', finished: 'Finished' };
    const RESULTS = { completed: ['is-ready', 'Passed'], failed: ['is-error', 'Failed'], cancelled: ['is-missing', 'Cancelled'], interrupted: ['is-missing', 'Interrupted'],
        queued: ['is-busy', 'Waiting'], running: ['is-busy', 'Running'], cancelling: ['is-busy', 'Cancelling'] };
    const TASKS = { connection_test: 'Connection test', malware_analysis: 'Malware analysis', threat_attribution: 'Threat attribution' };
    const SYSTEMS = [['', 'Not stated'], ['linux', 'Linux'], ['windows', 'Windows'], ['wsl', 'WSL (Linux on Windows)'], ['macos', 'macOS']];
    const SKILL_STATES = { installed: ['is-ready', 'Installed'], bundled: ['is-ready', 'Sent with each request'], outdated: ['is-missing', 'Update available'], modified: ['is-missing', 'Changed by you'], missing: ['is-missing', 'Missing'], incompatible: ['is-error', 'Not usable'] };
    const TOOL_STATES = { validated: ['valid', 'Validated'], installed: ['neutral', 'Installed, not validated'], manual_only: ['neutral', 'Manual use only'], unavailable: ['neutral', 'Not available'], unsupported: ['neutral', 'Not used'] };
    const READY = ['unverified', 'available', 'execution_failure'];

    let state = null, manifest = null, runs = [], failed = '', problem = '', busy = '', editingPath = false, draft = null, server = null, skillsOpen = false, timer = 0, loadId = 0;

    const shown = () => document.getElementById('settings-section-agentic-ai')?.classList.contains('active') && root.getClientRects().length > 0;
    const activeRun = () => runs.find(run => run.task === 'connection_test' && ACTIVE.includes(run.status));
    const button = (action, symbol, text, tone = 'secondary', extra = '') => `<button type="button" class="ai-btn ai-btn-${tone}" data-ag="${action}" ${extra}${busy ? ' disabled' : ''}>${icon(busy === action ? 'progress_activity' : symbol, busy === action ? 'ms-spin' : '')} ${esc(text)}</button>`;

    function row(name, tone, status, text, actions = '', body = '') {
        return `<div class="at-tool-row"><div class="at-tool-top"><div class="at-tool-info"><strong class="at-tool-name">${esc(name)}</strong><span class="at-tool-meta">${text}</span></div>
            <div class="at-tool-right"><span class="at-tool-status ${tone}">${esc(status)}</span></div></div>${body}${actions ? `<div class="eti-actions ag-actions">${actions}</div>` : ''}</div>`;
    }

    /** Where Hermes runs: the program on this computer, or its API server on another host, in WSL or in a container. */
    function connectionKind() {
        const s = state, remote = s.connection === 'server';
        if (!s.can_manage) return '';
        const choice = (id, glyph, label) => `<button type="button" data-ag="connect" data-run="${id}" class="${s.connection === id ? 'active' : ''}" aria-pressed="${s.connection === id}"${busy ? ' disabled' : ''}>${icon(glyph)} ${label}</button>`;
        return `<div class="ag-kind"><div class="mantis-tabs" role="group" aria-label="Where Hermes runs">${choice('local', 'desktop_windows', 'Program on this computer')}${choice('server', 'dns', 'Hermes API server')}</div>
            <p>${remote ? 'For Hermes on a Linux host, in WSL or in a container. Its API server must be turned on there.' : 'MANTIS starts the installed Hermes with a folder of its own. Your personal Hermes profile is not used.'}</p></div>`;
    }

    function serverRow() {
        const s = state, manage = s.can_manage, saved = s.server || {}, form = server || { url: saved.url || '', system: saved.system || '', allow_http: !!saved.allow_http, key: '' };
        const known = s.installed, tone = !known ? 'is-missing' : READY.includes(s.state) ? 'is-ready' : s.checked_at ? 'is-error' : 'is-missing';
        const status = !known ? 'Not configured' : READY.includes(s.state) ? 'Connected' : { key_rejected: 'Key rejected', tools_enabled: 'Tools enabled', incompatible: 'Incompatible', unavailable: 'No answer' }[s.problem] || 'Not checked';
        const text = manage ? `${known ? `<code>${esc(saved.url)}</code><br>` : ''}${READY.includes(s.state) ? `Hermes ${esc(s.version)} answers. Its model is selected on that server.` : esc(s.text)}` : READY.includes(s.state) ? 'Connected to a Hermes server.' : 'An administrator must check the connection.';
        if (!manage) return row('Hermes API server', tone, status, text);
        const field = (id, label, input, hint = '') => `<label for="${id}">${label}${hint ? ` <small>${hint}</small>` : ''}</label>${input}`;
        const body = `<form class="ag-form ag-server" data-ag-server novalidate><div>${field('ag-url', 'Address', `<input id="ag-url" class="ak-input" type="text" spellcheck="false" autocomplete="off" value="${esc(form.url)}" placeholder="http://127.0.0.1:8642">`)}</div>
            <div>${field('ag-key', 'Key', `<input id="ag-key" class="ak-input" type="password" autocomplete="new-password" value="${esc(form.key)}" placeholder="${saved.has_key ? 'Saved. Leave empty to keep it.' : 'Value of API_SERVER_KEY'}">`, 'API_SERVER_KEY of that Hermes')}</div>
            <div>${field('ag-system', 'System of the server', `<select id="ag-system" class="ak-input">${SYSTEMS.map(([id, label]) => `<option value="${id}"${form.system === id ? ' selected' : ''}>${label}</option>`).join('')}</select>`, 'Hermes does not report it')}</div>
            <label class="ag-check"><input id="ag-http" type="checkbox"${form.allow_http ? ' checked' : ''}> <span>Allow an unencrypted connection in my private network. Evidence and the key can then be read on that network.</span></label>
            <div class="eti-actions"><button type="submit" class="ai-btn ai-btn-${known ? 'secondary' : 'primary'}"${busy ? ' disabled' : ''}>${icon('save')} Save Connection</button>${known ? `${button('check', 'checklist', s.checked_at ? 'Check Again' : 'Check Connection', s.checked_at ? 'secondary' : 'primary')}${button('forget', 'delete', 'Remove', 'ghost')}` : ''}</div></form>
            <details class="eti-features"><summary><span>How to prepare the Hermes server</span></summary><ol class="ag-steps-text">
                <li>In the Hermes folder of that host, add to <code>.env</code>: <code>API_SERVER_ENABLED=true</code> and a long random <code>API_SERVER_KEY</code>.</li>
                <li>In its <code>config.yaml</code>, give the API server no tools: <code>platform_toolsets: {api_server: [context_engine]}</code>. Remove MCP servers from that profile, because Hermes does not list them here.</li>
                <li>In the same file, stop hidden repeats: <code>agent: {api_max_retries: 1, auto_recovery_cycles: 0, offline_wait_minutes: 0}</code>. Otherwise Hermes sends the evidence again each time a provider is overloaded.</li>
                <li>Start its gateway with <code>hermes gateway run</code>. It listens on <code>127.0.0.1:8642</code>. From Windows, WSL is usually reachable at that address. For another host use an SSH tunnel or HTTPS.</li>
                <li>A separate Hermes profile for MANTIS keeps your own chats and tools apart.</li></ol></details>`;
        return row('Hermes API server', tone, status, text, '', body);
    }

    function installation() {
        const s = state, manage = s.can_manage, found = s.installed;
        const tone = !found ? 'is-missing' : ['incompatible', 'unavailable'].includes(s.state) ? 'is-error' : s.checked_at ? 'is-ready' : 'is-missing';
        const status = !found ? 'Not installed' : s.state === 'incompatible' ? 'Incompatible' : s.state === 'unavailable' ? 'No answer' : s.checked_at ? 'Compatible' : 'Not checked';
        const parts = [];
        if (!found) parts.push(manage ? `${esc(s.text)} MANTIS does not install it. Install Hermes Agent yourself, then look again.` : 'An administrator can connect a Hermes installation of the server.');
        else {
            if (s.path) parts.push(`<code>${esc(s.path)}</code>`);
            if (s.state === 'incompatible') parts.push(`${esc(s.text)} MANTIS was tested with version ${esc(s.tested_version)}.`);
            else if (s.state === 'unavailable') parts.push('The program did not answer. Start it once in a terminal to see why, then check again.');
            else if (!s.checked_at) parts.push('The check asks the program for its version and options, and creates a separate Hermes folder for MANTIS. It contacts no model.');
            else if (s.version !== s.tested_version) parts.push(`MANTIS was tested with version ${esc(s.tested_version)}. This version has the same options.`);
        }
        const first = found && ['detected', 'incompatible', 'unavailable'].includes(s.state);
        const actions = !manage ? '' : `${found ? button('check', 'checklist', s.checked_at ? 'Check Again' : 'Check Installation', first ? 'primary' : 'secondary') : button('reload', 'refresh', 'Look Again', 'primary')}
            ${button('path', 'folder_open', editingPath ? 'Close' : 'Choose Program', 'ghost', `aria-expanded="${editingPath}" `)}
            ${found ? '' : `<a class="ai-btn ai-btn-ghost" href="${PROJECT}" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} Hermes Agent</a>`}`;
        const form = manage && editingPath ? `<form class="ag-form" data-ag-form novalidate><label for="ag-path">Full path of the Hermes program</label>
            <div class="ag-line"><input id="ag-path" class="ak-input" type="text" spellcheck="false" autocomplete="off" value="${esc(draft ?? s.custom_path)}" placeholder="Empty: MANTIS looks in the PATH">
            <button type="submit" class="ai-btn ai-btn-secondary"${busy ? ' disabled' : ''}>${icon('save')} Save Path</button></div></form>` : '';
        return row('Hermes installation', tone, status, parts.join('<br>'), actions, form);
    }

    function model() {
        const s = state, done = READY.includes(s.state), next = s.state === 'configuration_required';
        const text = done ? `${esc(s.provider)} · ${esc(s.model)}` : next ? (s.can_manage ? esc(s.text) : 'An administrator must select a provider and model.') : 'Check the installation first.';
        const body = s.can_manage && s.setup_command && (done || next) ? `<div class="ag-command"><p>${done ? 'To change the model, run this command' : 'Run this command'} in a terminal ${done ? '' : 'on the computer that runs MANTIS '}and follow the steps. Hermes stores the login in the folder of MANTIS, and your personal Hermes setup stays as it is.</p>
            <div class="ag-line"><code>${esc(s.setup_command)}</code><button type="button" class="ak-act-icon" data-ag="copy" title="Copy command" aria-label="Copy command">${icon('content_copy')}</button></div></div>` : '';
        return row('Provider and model', done ? 'is-ready' : next ? 'is-missing' : '', done ? 'Configured' : next ? 'Required' : 'Waiting', text, s.can_manage && next ? button('reload', 'refresh', 'I Have Selected a Model', 'primary') : '', body);
    }

    function connection() {
        const s = state, run = activeRun(), ready = READY.includes(s.state);
        const [tone, status] = run ? RESULTS[run.status] : s.state === 'available' ? ['is-ready', 'Working'] : s.state === 'execution_failure' ? ['is-error', 'Failed'] : [ready ? 'is-missing' : '', ready ? 'Not tested' : 'Waiting'];
        const text = s.state === 'available' && !run ? `The model last gave a valid answer on ${esc(formatDate(s.verified_at))}.`
            : ready ? 'Sends one short, harmless document about office plants to your model and checks the answer. Your provider may charge for the request.' : s.connection === 'server' ? 'Check the connection to the server first.' : 'Select a provider and model first.';
        const error = s.state === 'execution_failure' && !run ? `<p class="eti-message is-problem ag-gap">${icon('error')} <span>${esc(s.text)}</span></p>` : '';
        const actions = !s.can_manage || !ready ? '' : run ? `<button type="button" class="ai-btn ai-btn-secondary" data-ag="cancel" data-run="${esc(run.run_id)}"${run.status === 'cancelling' || busy ? ' disabled' : ''}>${icon('cancel')} ${run.status === 'cancelling' ? 'Cancelling' : 'Cancel'}</button>`
            : button('verify', 'lan', s.state === 'available' ? 'Verify Again' : s.state === 'execution_failure' ? 'Try Again' : 'Verify Connection', s.state === 'available' ? 'secondary' : 'primary');
        return row('Connection test', tone, status, text, actions, `${error}${run ? '<div id="ag-progress" class="ag-gap"></div>' : ''}`);
    }

    function history() {
        if (!runs.length) return '';
        return `<h4 class="ag-title">Recent Runs</h4><div class="at-list-panel">${runs.slice(0, 5).map(run => {
            const [tone, label] = RESULTS[run.status] || ['', run.status];
            const test = run.task === 'connection_test', meta = [formatDate(run.created_at), test ? '' : run.title, [run.provider, run.model].filter(Boolean).join(' · '), run.duration_s ? `${run.duration_s} s` : '', state.can_manage ? run.owner : ''].filter(Boolean);
            return `<div class="at-tool-row"><div class="at-tool-top"><div class="at-tool-info"><strong class="at-tool-name">${esc(TASKS[run.task] || run.task)}</strong><span class="at-tool-meta">${meta.map(esc).join(' · ')}</span></div>
                <div class="at-tool-right"><span class="at-tool-status ${tone}">${esc(test || run.status !== 'completed' ? label : 'Completed')}</span><button type="button" class="ak-act-btn" data-ag="${test ? 'open' : 'visit'}" data-run="${esc(run.run_id)}">${icon(test ? 'visibility' : 'arrow_forward')} <span>${test ? 'Details' : 'Open'}</span></button></div></div></div>`;
        }).join('')}</div>`;
    }

    /** Levels, skills, environment and tools, as the last check found them. */
    function capabilities() {
        if (!manifest) return '';
        const m = manifest, h = m.hermes, how = { measured: '', stated: ', stated by you', unknown: '' }[h.known_from] || '';
        const tested = h.state !== 'unverified';
        const levels = m.levels.map(l => `<div class="at-tool-row"><div class="at-tool-top"><div class="at-tool-info"><strong class="at-tool-name">${esc(l.label)}</strong><span class="at-tool-meta">${esc(l.text)}</span></div><div class="at-tool-right"><span class="at-tool-status ${l.state !== 'available' ? '' : tested ? 'is-ready' : 'is-missing'}">${{ available: tested ? 'Available' : 'Connection not tested', unsupported: 'Not supported' }[l.state] || 'Not available'}</span></div></div></div>`).join('');
        const skills = m.skills.map(k => { const [tone, label] = SKILL_STATES[k.state] || ['', k.state]; const restore = state.can_manage && ['modified', 'incompatible'].includes(k.state) ? `<button type="button" class="ak-act-btn" data-ag="restore" data-run="${esc(k.name)}"${busy ? ' disabled' : ''}>${icon('restore')} <span>Restore Original</span></button>` : '';
            return `<li><span><strong>${esc(k.name)}</strong> ${esc(k.version)}${['installed', 'bundled'].includes(k.state) ? '' : `<br>${esc(k.text)}`}</span><span class="ag-side"><span class="at-tool-status ${tone}">${esc(label)}</span>${restore}</span></li>`; }).join('');
        const tools = m.tools.map(t => `<li><span><strong>${esc(t.name)}</strong> ${t.runs_on === 'mantis' ? 'in MANTIS' : 'in Hermes'}${t.licensed ? ', commercial license' : ''}<br>${esc(t.text)}</span>${`<span class="at-tool-status ${(TOOL_STATES[t.state] || [''])[0] === 'valid' ? 'is-ready' : ''}">${esc((TOOL_STATES[t.state] || ['', t.state])[1])}</span>`}</li>`).join('');
        const broken = m.skills.filter(k => k.state === 'incompatible' || (k.state === 'missing' && tested)).length; // the first check installs them
        return `<details class="eti-features ag-details"${skillsOpen ? ' open' : ''} data-ag-details><summary><span>Capabilities, skills and tools</span>${broken ? `<span class="at-tool-status is-error">${broken} skill${broken > 1 ? 's need' : ' needs'} attention</span>` : ''}</summary>
                <div class="at-list-panel">${levels}</div>
                <ul class="ag-list"><li><span><strong>MANTIS runs on</strong><br>${esc(m.mantis.label)} ${esc(m.mantis.architecture)}</span></li><li><span><strong>Hermes runs on</strong><br>${esc([h.label, h.architecture].filter(Boolean).join(' '))}${how}${h.location === 'server' ? ', reached through its API server' : ', this computer'}</span></li>
                ${skills}${tools}</ul></details>`;
    }

    function access() {
        const s = state;
        if (!s.can_manage || !window.MantisAuth?.isServerMode?.()) return '';
        return `<div class="at-list-panel ag-gap">${row('Analysts can start analyses', s.analysts ? 'is-ready' : '', s.analysts ? 'Allowed' : 'Administrators only', 'Runs use the provider login of this server. Each person sees only their own runs and only cases and jobs that they can open.', button(s.analysts ? 'deny' : 'allow', s.analysts ? 'lock' : 'lock_open', s.analysts ? 'Restrict to Administrators' : 'Allow Analysts'))}</div>`;
    }

    function render() {
        if (!state) {
            root.innerHTML = `<div class="at-workbench">${header('')}${failed ? stateHtml('error', 'The state of Hermes could not be loaded', failed, `<button type="button" class="ai-btn ai-btn-secondary" data-ag="reload">${icon('refresh')} Try Again</button>`)
                : `<p class="eti-message" role="status">${icon('progress_activity', 'ms-spin')} Looking for Hermes</p>`}</div>`;
            return;
        }
        const s = state, tone = s.state === 'available' ? 'is-ready' : ['disabled', 'not_installed'].includes(s.state) ? '' : 'is-warn';
        const toggle = s.can_manage ? (s.enabled ? button('off', 'power_off', 'Turn Off', 'ghost') : button('on', 'power', 'Turn On', 'primary')) : '';
        const facts = [['Status', s.label, tone], ['Hermes version', s.version || '–', ''], ['Model', s.model || '–', ''], ['Last verified', s.verified_at ? formatDate(s.verified_at) : 'Never', '']];
        root.innerHTML = `<div class="at-workbench">${header(toggle)}
            <div class="at-overview" aria-label="Summary">${facts.map(([label, value, cls]) => `<div class="at-ov-item"><span class="at-ov-label">${label}</span><span class="at-ov-value ${cls}" title="${esc(value)}">${esc(value)}</span></div>`).join('')}</div>
            ${problem || failed ? `<p class="at-error ag-problem" role="alert">${esc(problem || failed)}</p>` : ''}
            ${s.enabled ? `${connectionKind()}<div class="at-list-panel">${s.connection === 'server' ? serverRow() : installation() + model()}${connection()}</div>${capabilities()}${access()}` : `<p class="eti-notice">${icon('info')}<span>${esc(s.text)}</span></p>`}
            <p class="hd-alert ag-gap">${icon('smart_toy')}<span><strong>What Hermes adds.</strong> Agentic Malware Analysis is in the job details of Malware Analysis, tab Agentic Analysis. Agentic Threat Attribution is in each case of Case Manager, tab Attribution. MANTIS AI keeps its own providers and does not need Hermes. Its Attribution function scores stored intelligence by fixed rules and is a different one.</span></p>
            ${history()}
            <p class="hd-alert">${icon('lock')}<span>An analysis sends the evidence that you select to the model provider that is configured in Hermes. Before you send, MANTIS shows what Hermes and the provider can keep. Hermes gets no tools, no files and no MANTIS keys. MANTIS does not install or update Hermes.</span></p></div>`;
        progress();
    }

    function header(actions) {
        return window.MantisPageHeader.render({ settingsSection: 'agentic-ai', title: 'Agentic AI', actionsHtml: actions });
    }

    function progress() {
        const box = document.getElementById('ag-progress'), run = activeRun();
        if (!box || !run) return;
        const seconds = run.started_at ? Math.max(0, Math.round((Date.now() - Date.parse(run.started_at)) / 1000)) : 0;
        showProgress(box, { label: run.status === 'cancelling' ? 'Stopping Hermes' : STAGES[run.stage] || 'Working', detail: `Stops by itself after ${run.timeout_s} seconds`, meta: run.started_at ? `${seconds} s` : '' });
    }

    /** Draws the page again and keeps the keyboard focus and the typed path. */
    function redraw() {
        const active = root.contains(document.activeElement) ? document.activeElement : null;
        const selector = active?.id ? `#${CSS.escape(active.id)}` : active?.dataset.run ? `[data-ag="${active.dataset.ag}"][data-run="${active.dataset.run}"]` : active?.dataset.ag ? `[data-ag="${active.dataset.ag}"]` : '';
        const at = active?.id === 'ag-path' ? active.selectionStart : null;
        render();
        const next = selector && root.querySelector(selector);
        if (next) { next.focus({ preventScroll: true }); if (at !== null) next.setSelectionRange(at, at); }
        else if (active) root.querySelector('.at-list-panel button:not(:disabled), .page-header button:not(:disabled)')?.focus({ preventScroll: true });
    }

    async function load() {
        clearTimeout(timer);
        const mine = ++loadId;
        let next = 1500;
        try {
            const [status, list, found] = await Promise.all([getJson(`${API}/status`), getJson(`${API}/runs`), activeRun() && manifest ? manifest : getJson(`${API}/capabilities`)]);
            if (mine !== loadId) return;
            const before = JSON.stringify([state, manifest, runs.map(r => [r.run_id, r.status]), failed]);
            state = status; runs = list.runs; manifest = found; failed = '';
            // While a test runs, only its progress changes.
            if (JSON.stringify([state, manifest, runs.map(r => [r.run_id, r.status]), failed]) === before) progress(); else redraw();
        } catch (error) {
            if (mine !== loadId) return;
            failed = error.message; next = 5000;
            redraw();
        }
        if (activeRun() && shown()) timer = setTimeout(load, next);
    }

    async function send(action, method, path, body) {
        if (busy) return false;
        busy = action; problem = ''; redraw();
        let ok = true;
        try { await getJson(`${API}/${path}`, { method, headers: { 'Content-Type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) }); }
        catch (error) { problem = error.message; ok = false; }
        busy = ''; redraw();
        await load();
        return ok;
    }

    async function details(id) {
        let run, result = null, note = '';
        try {
            run = await getJson(`${API}/runs/${id}`);
            if (run.status === 'completed') result = await getJson(`${API}/runs/${id}/result`).catch(error => { note = error.message; });
        } catch (error) { return window.showNotification?.(error.message, 'error'); }
        const [, label] = RESULTS[run.status] || ['', run.status], json = result ? JSON.stringify(result, null, 2) : '';
        const facts = [['Result', label], ['Started', formatDate(run.started_at || run.created_at)], ['Duration', run.duration_s ? `${run.duration_s} s` : ''], ['Model', [run.provider, run.model].filter(Boolean).join(' · ') || 'Not reported'], ['Hermes version', run.hermes_version], ['Run ID', run.run_id]];
        const modal = openModal({ title: 'Connection test', body: `<dl class="ag-facts">${facts.filter(f => f[1]).map(([k, v]) => `<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>
            ${run.error || note ? `<p class="eti-message is-problem">${icon('error')} <span>${esc(run.error?.message || note)}</span></p>` : ''}
            ${result ? `<p class="ag-note">The model read the test document and its answer agrees with it.</p><table class="ag-table"><thead><tr><th>Plant</th><th>Place</th><th>Pots</th></tr></thead><tbody>${result.result.plants.map(p => `<tr><td>${esc(p.name)}</td><td>${esc(p.place)}</td><td>${esc(p.pots)}</td></tr>`).join('')}
                <tr><td colspan="2">Total</td><td>${esc(result.result.total_pots)}</td></tr></tbody></table>` : ''}
            <h4 class="ag-title">Steps</h4><ol class="ag-steps">${run.events.map(e => `<li><span>${esc(STAGES[e.stage] || e.stage)}</span><time>${esc(new Date(e.at).toLocaleTimeString())}</time></li>`).join('')}</ol>`,
            footer: result ? `<button type="button" class="ai-btn ai-btn-secondary" data-save>${icon('download')} Download JSON</button>` : '' });
        modal.querySelector('[data-save]')?.addEventListener('click', () => {
            const link = document.createElement('a');
            link.href = URL.createObjectURL(new Blob([json], { type: 'application/json' }));
            link.download = `${run.run_id}.json`;
            link.click();
            setTimeout(() => URL.revokeObjectURL(link.href), 1000);
        });
    }

    const ACTIONS = {
        async connect(id) {
            if (id === state.connection) return;
            if (activeRun()) { problem = 'Cancel the connection test first.'; return redraw(); }
            server = null; editingPath = false;
            await send('connect', 'PUT', 'settings', { connection: id });
        },
        async forget() {
            if (!await window.mantisConfirm({ title: 'Remove this server?', message: 'MANTIS forgets the address and the key. Results of earlier analyses stay.', confirmText: 'Remove', danger: true })) return;
            server = null;
            send('forget', 'DELETE', 'server');
        },
        allow: () => send('allow', 'PUT', 'settings', { analysts: true }),
        deny: () => send('deny', 'PUT', 'settings', { analysts: false }),
        async restore(name) {
            if (!await window.mantisConfirm({ title: 'Restore the original skill?', message: `${name} gets the text of MANTIS again. Your version is kept as a backup in the data folder.`, confirmText: 'Restore' })) return;
            send('restore', 'POST', `skills/${name}/restore`);
        },
        visit(id) {
            const run = runs.find(r => r.run_id === id), target = run?.target || {};
            if (run?.task === 'threat_attribution') window.tiCases?.openCase(target.case_id, 'attribution');
            else if (run) {
                document.querySelector('.nav-item[data-tab="binary-lab"]')?.click();
                window.openBinaryLabJob?.(target.job_id, target.sample_index, { label: 'Agentic AI', go: () => window.openSettingsSection?.('agentic-ai') }, 'agentic');
            }
        },
        async reload() { if (busy) return; busy = 'reload'; problem = ''; redraw(); await load(); busy = ''; redraw(); },
        check: () => send('check', 'POST', 'check'),
        verify: () => send('verify', 'POST', 'runs'),
        cancel: id => send('cancel', 'POST', `runs/${id}/cancel`),
        open: details,
        on: () => send('on', 'PUT', 'settings', { enabled: true }),
        async off() {
            if (activeRun() && !await window.mantisConfirm({ title: 'Turn off Hermes', message: 'This cancels the test in progress. Your Hermes installation and its settings stay as they are.', confirmText: 'Turn Off' })) return;
            send('off', 'PUT', 'settings', { enabled: false });
        },
        path() { editingPath = !editingPath; draft = null; redraw(); if (editingPath) document.getElementById('ag-path')?.focus(); },
        async copy() {
            const ok = await copyText(state.setup_command);
            window.showNotification?.(ok ? 'Command copied' : 'The command could not be copied. Select it and copy it yourself.', ok ? 'success' : 'error');
        }
    };
    root.addEventListener('click', event => {
        const target = event.target.closest('[data-ag]');
        if (target) ACTIONS[target.dataset.ag](target.dataset.run);
    });
    const readServer = () => ({ url: document.getElementById('ag-url').value.trim(), key: document.getElementById('ag-key').value, system: document.getElementById('ag-system').value, allow_http: document.getElementById('ag-http').checked });
    root.addEventListener('input', event => { if (event.target.id === 'ag-path') draft = event.target.value; else if (event.target.closest('[data-ag-server]')) server = readServer(); });
    root.addEventListener('toggle', event => { if (event.target.matches?.('[data-ag-details]')) skillsOpen = event.target.open; }, true);
    root.addEventListener('submit', async event => {
        event.preventDefault();
        if (event.target.matches('[data-ag-server]')) {
            const values = readServer();
            server = { ...values };
            if (!await send('save', 'PUT', 'settings', { server: values })) return;
            server = null; // the page does not keep the key once it is stored
            await send('check', 'POST', 'check');
            return;
        }
        if (await send('save', 'PUT', 'settings', { path: document.getElementById('ag-path').value })) { editingPath = false; draft = null; redraw(); }
    });
    document.addEventListener('mantis:user-changed', () => { clearTimeout(timer); state = null; manifest = null; server = null; runs = []; failed = problem = ''; editingPath = false; draft = null; loadId += 1; if (shown()) { render(); load(); } });

    window.refreshAgenticSettings = () => { problem = ''; if (!state) render(); load(); };
})();

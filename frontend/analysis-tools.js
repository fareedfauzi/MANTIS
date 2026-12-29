/**
 * Settings, Analysis Tools: the one place where the engines of the Malware Lab are found, installed and checked.
 * "Verified" comes only from a check that ran the program on the computer of MANTIS (backend/analysis_engines.py).
 */
(function () {
    const { escapeHtml: esc, icon, formatBytes, formatDate, stateHtml, progressHtml, getJson } = window.MantisUtils;
    const API = '/api/binary-lab/tools', BUSY = ['queued', 'downloading', 'verifying', 'extracting'];
    const INSTALLABLE = ['ghidra', 'ilspycmd', 'goresym'];
    const EXAMPLES = { ida: ['C:\\Program Files\\IDA Professional 9.3', '/opt/idapro-9.3'], ghidra: ['C:\\Tools\\ghidra', '/opt/ghidra'], ilspycmd: ['C:\\Tools\\ilspycmd.exe', '/usr/local/bin/ilspycmd'], goresym: ['C:\\Tools\\GoReSym.exe', '/usr/local/bin/GoReSym'] };
    const HINTS = { ida: 'The IDA Pro folder, or its idat program', ghidra: 'The Ghidra folder, or support/analyzeHeadless in it', ilspycmd: 'The ilspycmd program or its folder', goresym: 'The GoReSym program or its folder' };
    let data = null, failed = '', problem = null, editing = '', draft = '', timer = 0, loadId = 0;
    const root = () => document.getElementById('settings-analysis-tools-mount');
    const shown = () => document.getElementById('settings-section-analysis-tools')?.classList.contains('active');
    const locked = () => data.running;
    const button = (act, text, id = '', tone = 'secondary', extra = '') => `<button type="button" class="ai-btn ai-btn-${tone}" data-at="${act}" data-id="${id}" ${extra}>${text}</button>`;
    const status = (tone, text) => `<span class="at-tool-status ${tone}">${esc(text)}</span>`;
    const sentence = (...parts) => parts.filter(Boolean).join(' ');

    function row(id, name, meta, state, actions, body = '') {
        const text = problem?.id === id ? `<p class="at-error" role="alert">${esc(problem.text)}</p>` : '';
        return `<div class="at-tool-row" data-tool-row="${id}"><div class="at-tool-top"><div class="at-tool-info"><strong class="at-tool-name">${esc(name)}</strong><span class="at-tool-meta">${meta}</span></div>
            <div class="at-tool-right">${state}${actions ? `<span class="at-row-actions">${actions}</span>` : ''}</div></div>${body}${text}</div>`;
    }

    /** Progress of a download of MANTIS, or its error. */
    function installing(tool) {
        if (!tool || (!BUSY.includes(tool.status) && tool.status !== 'error')) return '';
        const loading = tool.status === 'downloading' && tool.total, label = { queued: 'Waiting', downloading: 'Downloading', verifying: 'Comparing the checksum', extracting: 'Unpacking', error: 'Not installed' }[tool.status];
        return progressHtml({ percent: loading ? tool.downloaded / tool.total * 100 : null, state: tool.status === 'error' ? 'failed' : 'running', label, detail: tool.status === 'error' ? tool.error : loading ? `${formatBytes(tool.downloaded)} of ${formatBytes(tool.total)}` : '' });
    }

    function engineRow(engine) {
        const tool = data.tools.find(item => item.id === engine.id), [tone, text] = window.MantisEngineStates[engine.state], open = editing === engine.id;
        const found = !['not_configured'].includes(engine.state), usable = ['configured', 'detected', 'verified'].includes(engine.state) || (engine.state === 'failed' && engine.checked_at);
        const source = { saved: '', environment: 'Set in the environment.', detected: 'Found automatically.' }[engine.source] || '';
        const meta = [esc(engine.use), engine.path ? `<code>${esc(engine.path)}</code>` : '', esc(sentence(source, engine.detail, engine.checked_at ? `Checked ${formatDate(engine.checked_at)}.` : ''))].filter(Boolean).join('<br>');
        const canInstall = INSTALLABLE.includes(engine.id) && !tool?.installed && !usable;
        const actions = sentence(
            canInstall ? button('install', `Install <small>${formatBytes(tool.size)}</small>`, engine.id, 'secondary', locked() ? 'disabled' : '') : '',
            usable ? button('check', engine.state === 'verified' ? 'Verify Again' : 'Verify', engine.id, 'secondary', engine.checking ? 'disabled' : '') : '',
            button('edit', open ? 'Close' : found ? 'Change' : 'Set Path', engine.id, 'ghost', `aria-expanded="${open}"`));
        return row(engine.id, engine.label, meta, engine.checking ? status('is-busy', 'Checking') : status(tone, text), actions, `${installing(tool)}${open ? editor(engine) : ''}`);
    }

    function editor(engine) {
        const windows = data.platform === 'windows', browse = windows && !window.isServerMode?.();
        const upload = engine.id === 'ida' && !windows ? `<div class="at-ida-linux"><p class="at-tool-meta">Or let MANTIS unpack your licensed IDA Pro for Linux from a ZIP archive.</p>
            <div class="at-line"><input class="ak-input" type="url" data-ida-url placeholder="https://.../ida-pro-linux.zip" aria-label="Personal download link of IDA Pro">${button('ida-url', 'Download', 'ida', 'secondary', locked() ? 'disabled' : '')}</div>
            <div class="at-line"><input class="at-file-input" type="file" accept=".zip,application/zip" data-ida-file aria-label="ZIP archive of IDA Pro">${button('ida-file', 'Upload', 'ida', 'secondary', locked() ? 'disabled' : '')}</div></div>` : '';
        return `<form class="at-path" data-path-form="${engine.id}" novalidate><label for="at-path-input">${HINTS[engine.id]} on the computer that runs MANTIS</label>
            <div class="at-line"><input id="at-path-input" class="ak-input hd-mono" type="text" spellcheck="false" autocomplete="off" value="${esc(draft)}" placeholder="${esc(EXAMPLES[engine.id][windows ? 0 : 1])}">
                ${browse ? button('browse', 'Browse', engine.id) : ''}<button type="submit" class="ai-btn ai-btn-primary">Save</button></div>
            ${engine.source === 'saved' ? '<button type="button" class="bl-link" data-at="automatic" data-id="' + engine.id + '">Forget this path and search automatically</button>' : ''}</form>${upload}`;
    }

    function supportRow(tool) {
        const state = BUSY.includes(tool.status) ? status('is-busy', 'Installing') : tool.installed ? status('is-ready', 'Installed') : status('', 'Not installed');
        return row(tool.id, tool.label, `For ${esc(tool.needed_by.replace(/ \(optional\)/, ', optional'))}`, state,
            tool.installed ? '' : button('install', `Install <small>${formatBytes(tool.size)}</small>`, tool.id, 'secondary', locked() ? 'disabled' : ''), installing(tool));
    }

    function render() {
        const mount = root();
        if (!mount) return;
        const active = mount.contains(document.activeElement) ? document.activeElement : null, focus = active?.id === 'at-path-input' ? '#at-path-input' : active?.dataset.at ? `[data-at="${active.dataset.at}"][data-id="${active.dataset.id}"]` : '';
        if (editing && mount.querySelector('#at-path-input')) draft = mount.querySelector('#at-path-input').value;
        const header = window.MantisPageHeader.render({ settingsSection: 'analysis-tools', title: 'Analysis Tools' });
        if (!data) {
            mount.innerHTML = header + (failed ? stateHtml('error', 'The tools could not be read', failed, button('reload', 'Try Again')) : stateHtml('loading', 'Looking for the tools'));
            return;
        }
        const extras = data.tools.filter(tool => tool.source === 'pinned' && !INSTALLABLE.includes(tool.id));
        mount.innerHTML = `${header}${failed ? `<p class="hd-alert error" role="alert">This page may be old. ${esc(failed)}</p>` : ''}
            <section class="at-group"><header><h2>Analysis engines</h2><p>MANTIS uses an engine as soon as it is found. Verify runs it once on a few harmless bytes and shows whether it works without a window. Nothing leaves this computer.</p></header>
                <div class="at-list-panel">${data.engines.map(engineRow).join('')}</div></section>
            <section class="at-group"><header><h2>Runtimes and extras</h2><p>Downloads come from the projects themselves and are compared with a fixed checksum. ${esc(formatBytes(data.disk_free))} are free on this disk.</p></header>
                <div class="at-list-panel">${extras.map(supportRow).join('')}</div></section>`;
        if (focus) mount.querySelector(focus)?.focus({ preventScroll: true });
    }

    function use(next) {
        const before = data && JSON.stringify(data.engines.map(engine => [engine.id, engine.state, engine.path]));
        const changed = before !== null && before !== JSON.stringify(next.engines.map(engine => [engine.id, engine.state, engine.path]));
        data = next;
        render();
        if (changed) {
            window.dispatchEvent(new CustomEvent('analysis-tools-changed'));
            window.DeploymentMode?.fetch?.();
        }
        clearTimeout(timer);
        if ((data.running || data.engines.some(engine => engine.checking)) && shown()) timer = setTimeout(refresh, 1000);
    }

    async function refresh() {
        clearTimeout(timer);
        const mine = ++loadId;
        if (!data) render();
        try {
            const next = await getJson(API);
            if (mine !== loadId) return;
            failed = '';
            use(next);
        } catch (error) { if (mine === loadId) { failed = error.message; render(); } }
    }

    async function send(id, url, options) {
        problem = null;
        loadId += 1;  // an older answer must not replace this one
        try {
            await getJson(url, options);
            await refresh();
            return true;
        } catch (error) { problem = { id, text: error.message }; render(); return false; }
    }
    const json = (method, body) => ({ method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

    async function savePath(id, path) {
        if (await send(id, `${API}/${id}/path`, json('PUT', { path }))) { editing = ''; draft = ''; render(); root().querySelector(`[data-at="edit"][data-id="${id}"]`)?.focus(); window.showNotification(path ? 'The path was saved. Verify the engine next.' : 'MANTIS searches for this engine automatically.', 'success'); }
    }

    const actions = {
        reload: refresh,
        install: id => send(id, `${API}/install`, json('POST', { tools: [id] })),
        check: id => send(id, `${API}/${id}/check`, { method: 'POST' }),
        automatic: id => savePath(id, ''),
        edit: id => {
            problem = null;
            const open = editing !== id;
            editing = '';
            render();
            if (!open) return;
            editing = id;
            const engine = data.engines.find(item => item.id === id);
            draft = engine.source === 'saved' ? engine.path : '';
            render();
            root().querySelector('#at-path-input').focus();
        },
        async browse(id) {
            try {
                const input = root().querySelector('#at-path-input');
                const found = await getJson(id === 'ida' ? `${API}/ida-browse?initial=` : `/api/binary-lab/select-${id}?${id === 'ghidra' ? 'mode=folder&' : ''}initial=${encodeURIComponent(input.value)}`);
                if (!found.cancelled && found.path) { root().querySelector('#at-path-input').value = found.path; }
            } catch (error) { problem = { id, text: error.message }; render(); }
        },
        'ida-url': id => {
            const url = root().querySelector('[data-ida-url]').value.trim();
            if (url) send(id, `${API}/install`, json('POST', { tools: [], ida_url: url }));
            else { problem = { id, text: 'Enter your download link of IDA Pro first.' }; render(); }
        },
        'ida-file': id => {
            const file = root().querySelector('[data-ida-file]').files[0], form = new FormData();
            if (!file) { problem = { id, text: 'Choose the ZIP archive of IDA Pro first.' }; return render(); }
            form.append('file', file, file.name);
            send(id, `${API}/ida-upload`, { method: 'POST', body: form });
        },
    };
    document.addEventListener('click', event => { const el = event.target.closest?.('#settings-analysis-tools-mount [data-at]'); if (el) actions[el.dataset.at](el.dataset.id); });
    document.addEventListener('submit', event => {
        const id = event.target.dataset?.pathForm;
        if (!id) return;
        event.preventDefault();
        const path = event.target.querySelector('input').value.trim();
        if (path) savePath(id, path);
        else { problem = { id, text: 'Enter a path first.' }; render(); }
    });

    window.refreshAnalysisTools = refresh;
})();

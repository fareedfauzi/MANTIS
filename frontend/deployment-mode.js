/**
 * Deployment mode, the Settings page Deployment & Storage, and the shared storage of a Team Server.
 * MANTIS_MODE and MANTIS_HOST decide the mode and the address when MANTIS starts, so this page only shows them.
 */
(function () {
    let deployment = null, failed = '', tab = 'overview', wired = false;
    const { escapeHtml: esc, icon, formatBytes, formatDate, stateHtml } = window.MantisUtils;
    const isServerMode = () => deployment?.mode === 'server';
    window.isServerMode = isServerMode;
    const isAdmin = () => !!window.MantisAuth?.isAdmin?.();
    const mount = () => document.getElementById('settings-deployment-mount');
    const files = (amount) => `${amount} ${amount === 1 ? 'file' : 'files'}`;

    const STORES = {
        samples: { title: 'Malware Samples', types: 'PE, ELF, Mach-O, .NET, IDA databases and Ghidra archives', use: 'Choose them in Malware Analysis and Reverse Engineering Utilities under Shared storage. Upload a ZIP archive there directly, because MANTIS does not open archives from this storage.' },
        stealer_logs: { title: 'Credential Stealer Archives', types: 'TXT, LOG, CSV, ZIP, RAR and 7Z', use: 'An administrator scans them in Stealer Intelligence.' },
    };
    const uploads = { samples: [], stealer_logs: [] };  // what this page sent, newest last
    const ENGINE_STATES = { not_configured: ['', 'Not configured'], configured: ['is-warn', 'Configured, not verified'], detected: ['is-warn', 'Detected, not verified'], verified: ['is-ready', 'Verified'], failed: ['is-error', 'Failed'] };
    window.MantisEngineStates = ENGINE_STATES;

    async function fetchDeploymentConfig() {
        try {
            const response = await fetch('/api/config/deployment');
            if (!response.ok) throw new Error(`The server answered with an error (${response.status}).`);
            deployment = await response.json();
            window.MANTIS_DEPLOYMENT = deployment;
            failed = '';
        } catch (error) {
            console.warn('[DeploymentMode] Failed to fetch deployment config:', error);
            failed = error instanceof TypeError ? 'The MANTIS server cannot be reached.' : error.message;
        }
        if (deployment) applyModeClasses();
        render();
        enhanceFeatureViews();
        return failed ? null : deployment;
    }

    /** After an upload or a deletion only the files are new. The whole deployment takes longer to read. */
    async function refreshFiles() {
        try {
            const response = await fetch('/api/staging/list');
            if (!response.ok) throw new Error();
            deployment.staging = await response.json();
        } catch (_) { return fetchDeploymentConfig(); }  // it names the problem on the page
        render();
        enhanceFeatureViews();
    }

    function applyModeClasses() {
        document.body.classList.toggle('mantis-server-mode', isServerMode());
        document.body.classList.toggle('mantis-workstation-mode', !isServerMode());
        window.MantisAuth?.syncUserRoleUI?.();
    }

    // ---- Page ----
    function render() {
        const root = mount();
        if (!root || (deployment && !isServerMode())) return;
        if (!root.firstElementChild) {
            root.innerHTML = `${window.MantisPageHeader.render({ settingsSection: 'deployment', title: 'Deployment & Storage' })}
                <div class="mantis-tabs" role="tablist" aria-label="Deployment and storage">${[['overview', 'Overview'], ['storage', 'Shared Storage']].map(([id, text]) => `<button type="button" role="tab" id="deploy-tab-${id}" aria-controls="deploy-pane-${id}" data-deploy-tab="${id}">${text}</button>`).join('')}</div>
                <div id="deploy-pane-overview" role="tabpanel" aria-labelledby="deploy-tab-overview"></div><div id="deploy-pane-storage" role="tabpanel" aria-labelledby="deploy-tab-storage"></div>`;
        }
        wire(root);
        root.querySelectorAll('[data-deploy-tab]').forEach(el => { const on = el.dataset.deployTab === tab; el.classList.toggle('active', on); el.setAttribute('aria-selected', String(on)); });
        root.querySelectorAll('[role="tabpanel"]').forEach(el => { el.hidden = el.id !== `deploy-pane-${tab}`; });
        const overview = root.querySelector('#deploy-pane-overview'), storage = root.querySelector('#deploy-pane-storage');
        if (!deployment?.staging) {  // before sign-in the server names the mode only
            const state = failed ? stateHtml('error', 'The deployment could not be read', failed, '<button type="button" class="sigma-btn-secondary" data-deploy="refresh">Try Again</button>') : stateHtml('loading', 'Reading the deployment');
            overview.innerHTML = storage.innerHTML = state;
            return;
        }
        overview.innerHTML = overviewHtml();
        if (!storage.querySelector('[data-store]')) storage.innerHTML = storageHtml();
        Object.keys(STORES).forEach(drawStore);
        const note = storage.querySelector('[data-storage-problem]');
        note.hidden = !failed;
        note.textContent = failed ? `The list may be old. ${failed}` : '';
    }

    const group = (title, body, action = '') => `<section class="deploy-group"><header><h2>${title}</h2>${action}</header>${body}</section>`;
    const facts = rows => `<dl class="deploy-facts">${rows.filter(Boolean).map(([label, value, note]) => `<div><dt>${label}</dt><dd>${value}${note ? `<small>${note}</small>` : ''}</dd></div>`).join('')}</dl>`;

    function overviewHtml() {
        const run = deployment.runtime, system = { Windows: 'Windows', Linux: 'Linux', Darwin: 'macOS' }[run?.os] || run?.os;
        const reach = { network: 'Other computers can connect', local: 'Only this server can connect, for example a proxy on it', unknown: 'The launcher did not report the address' }[run?.reach];
        const waiting = run?.restart_required || [];
        const engines = (deployment.engines || []).map(engine => { const [tone, text] = ENGINE_STATES[engine.state]; return `<li><span>${esc(engine.label)}</span><span class="at-tool-status ${tone}">${text}</span></li>`; }).join('');
        return `${waiting.length ? `<p class="hd-alert warn" role="status">${icon('warning')}<span><strong>Restart required.</strong> ${waiting.map(name => `<code>${esc(name)}</code>`).join(' and ')} changed in .env and ${waiting.length === 1 ? 'does' : 'do'} not apply yet.</span></p>` : ''}
            ${group('Current deployment', facts([
                ['Mode', 'Team Server', 'Everyone signs in with their own account'],
                run && ['Operating system', esc([system, run.os_release].filter(Boolean).join(' '))],
                run && ['Network', run.host ? `<code>${esc(`${run.host}${run.port ? `:${run.port}` : ''}`)}</code>` : 'Unknown', reach],
                ['Files', 'Browser upload and shared storage', 'File dialogs of the server are off'],
                ['Analysis engines', 'Run without a window', 'Nobody has to be signed in on the server'],
            ]))}
            ${group('Analysis engines', `<ul class="deploy-engines">${engines}</ul>`, isAdmin() ? '<button type="button" class="sigma-btn-secondary" data-deploy="tools">Open Analysis Tools</button>' : '')}
            ${isAdmin() ? group('Change the mode', `<p class="hd-muted">The mode is chosen when MANTIS starts. Stop MANTIS on the server and start it with one of these commands.</p>
                <div class="hd-table-wrap"><table class="hd-table deploy-modes"><thead><tr><th></th><th>Workstation</th><th>Team Server</th></tr></thead><tbody>
                    <tr><th scope="row">Start</th><td><code>${startCommand('workstation')}</code></td><td><code>${startCommand('server')}</code></td></tr>
                    <tr><th scope="row">People</th><td>One, without sign-in</td><td>Several, each with an account</td></tr>
                    <tr><th scope="row">Reachable from</th><td>This computer only</td><td>The network</td></tr>
                    <tr><th scope="row">Files</th><td>Paths and file dialogs of the computer</td><td>Browser upload and shared storage</td></tr></tbody></table></div>
                <p class="hd-muted">The choice is saved as <code>MANTIS_MODE</code> in the .env file. <code>MANTIS_HOST</code> sets another network address and applies after a restart.</p>`) : ''}`;
    }
    const startCommand = mode => deployment.runtime?.os === 'Windows' ? `run.bat --${mode}` : `./start_linux.sh --${mode}`;

    // ---- Shared storage ----
    function storageHtml() {
        const limit = formatBytes(deployment.staging_max_bytes), folders = deployment.directories;
        return `<p class="hd-alert error" role="alert" data-storage-problem hidden></p>
            <div class="deploy-rules"><p>${icon('group')}<span><strong>Shared with the whole team.</strong> Everyone who signs in can see, upload and analyze these files. Only administrators can delete them, and MANTIS never deletes them by itself. Results of analyses are not shared here.</span></p>
                <button type="button" class="sigma-btn-secondary" data-deploy="refresh">${icon('refresh')} Refresh</button></div>
            ${Object.entries(STORES).map(([id, store]) => `<section class="deploy-group" data-store="${id}"><header><h2>${store.title} <span class="hd-muted" data-store-count role="status"></span></h2></header>
                <label class="hd-dropzone deploy-drop"><input type="file" multiple data-store-input aria-label="Upload to ${store.title}">${icon('cloud_upload')}<div><strong>Drop files here or browse</strong><span>${store.types}. Up to ${limit} per file.</span></div></label>
                <div data-store-uploads></div><div data-store-list></div><p class="hd-muted deploy-use">${store.use}</p></section>`).join('')}
            ${folders ? `<details class="deploy-fold"><summary>Copy large files on the server</summary><p class="hd-muted">Files that you copy into these folders, for example with SFTP or a network share, appear after a refresh.</p>
                <dl class="deploy-facts">${[['samples', folders.staging_samples], ['stealer_logs', folders.staging_stealer]].map(([id, path]) => `<div><dt>${STORES[id].title}</dt><dd><code>${esc(path)}</code></dd></div>`).join('')}</dl></details>` : ''}`;
    }

    function drawStore(id) {
        const box = mount()?.querySelector(`[data-store="${id}"]`);
        if (!box) return;
        const items = deployment.staging[id] || [], admin = isAdmin(), known = items.filter(item => !item.is_dir);
        box.querySelector('[data-store-count]').textContent = items.length ? `${files(items.length)}, ${formatBytes(known.reduce((sum, item) => sum + item.size_bytes, 0))}${known.length < items.length ? ' without folders' : ''}` : '';
        box.querySelector('[data-store-list]').innerHTML = items.length ? `<div class="hd-table-wrap deploy-files dark-scroll"><table class="hd-table"><thead><tr><th>Name</th><th>Size</th><th>Added</th>${admin ? '<th><span class="account-hidden">Actions</span></th>' : ''}</tr></thead><tbody>
            ${items.map(item => `<tr><td class="deploy-name">${esc(item.name)}</td><td>${item.is_dir ? 'Folder' : esc(formatBytes(item.size_bytes))}</td><td>${esc(formatDate(item.modified))}</td>${admin ? `<td><button type="button" class="sgm-icon-btn" data-deploy="delete" data-name="${esc(item.name)}" title="Delete" aria-label="Delete ${esc(item.name)}">${icon('delete')}</button></td>` : ''}</tr>`).join('')}</tbody></table></div>`
            : '<p class="deploy-empty">No files yet.</p>';
        drawUploads(id);
    }

    const UPLOAD_STATES = { waiting: ['', 'Waiting'], sending: ['is-busy', 'Uploading'], storing: ['is-busy', 'Saving'], saved: ['is-ready', 'Saved'], failed: ['is-error', 'Not saved'] };
    function drawUploads(id) {
        const box = mount()?.querySelector(`[data-store="${id}"] [data-store-uploads]`), rows = uploads[id];
        if (!box) return;
        if (!rows.length) { box.innerHTML = ''; return; }
        const at = box.contains(document.activeElement) ? document.activeElement.dataset : null;
        const done = rows.filter(row => row.state === 'saved').length, bad = rows.filter(row => row.state === 'failed').length, busy = rows.length - done - bad;
        const summary = busy ? `${done + bad} of ${rows.length} finished` : !bad ? `${files(done)} saved` : !done ? `${files(bad)} not saved` : `${done} saved, ${bad} not saved`;
        box.innerHTML = `<div class="deploy-uploads"><header><strong role="status">${summary}</strong><span>${!busy && rows.some(row => row.state === 'failed' && !row.final) ? '<button type="button" class="bl-link" data-deploy="retry-all">Retry failed files</button>' : ''}${busy ? '' : '<button type="button" class="bl-link" data-deploy="clear">Clear</button>'}</span></header>
            <ul>${rows.map((row, index) => { const [tone, text] = UPLOAD_STATES[row.state]; return `<li><span class="deploy-name">${esc(row.file.name)}</span>${row.state === 'sending' ? `<progress max="100" value="${row.percent}" aria-label="Upload of ${esc(row.file.name)}"></progress>` : ''}<span class="at-tool-status ${tone}">${row.state === 'sending' ? `${row.percent}%` : text}</span>
                ${row.state === 'sending' ? `<button type="button" class="bl-link" data-deploy="cancel" data-index="${index}">Cancel</button>` : row.state === 'failed' && !row.final ? `<button type="button" class="bl-link" data-deploy="retry" data-index="${index}">Retry</button>` : ''}${row.detail ? `<small>${esc(row.detail)}</small>` : ''}</li>`; }).join('')}</ul></div>`;
        if (at?.deploy) box.querySelector(`[data-deploy="${at.deploy}"]${at.index ? `[data-index="${at.index}"]` : ''}`)?.focus();
    }

    /** Sends one file. The result belongs to this file only, so a problem never touches the others. */
    const sendFile = (id, row) => new Promise(resolve => {
        const finish = (state, detail = '') => { row.request = null; Object.assign(row, { state, detail }); resolve(); };
        if (row.file.size > deployment.staging_max_bytes) { row.final = true; return finish('failed', `Larger than the limit of ${formatBytes(deployment.staging_max_bytes)}.`); }
        const request = row.request = new XMLHttpRequest(), form = new FormData();
        form.append('category', id);
        form.append('files', row.file);
        Object.assign(row, { state: 'sending', percent: 0, detail: '' });
        request.upload.onprogress = event => { const percent = event.lengthComputable ? Math.min(99, Math.floor(event.loaded / event.total * 100)) : 0; if (percent !== row.percent) { row.percent = percent; drawUploads(id); } };
        request.upload.onload = () => { row.state = 'storing'; drawUploads(id); };
        request.onload = () => {
            let data = {};
            try { data = JSON.parse(request.responseText); } catch (_) { /* the status says enough */ }
            if (request.status === 401) window.MantisAuth?.sessionEnded?.();
            if (request.status === 200 && data.success) finish('saved');
            else finish('failed', data.results?.[0]?.detail || (request.status === 401 ? 'Your session ended. Sign in and retry.' : typeof data.detail === 'string' ? data.detail : `The server answered with an error (${request.status}).`));
        };
        request.onerror = () => finish('failed', 'The connection was interrupted. Nothing was saved.');
        request.onabort = () => finish('failed', 'Canceled. Nothing was saved.');
        request.open('POST', '/api/staging/upload');
        request.send(form);
    });

    const running = {};
    async function runUploads(id) {
        drawUploads(id);
        if (running[id]) return;
        running[id] = true;
        for (let row; (row = uploads[id].find(entry => entry.state === 'waiting'));) { await sendFile(id, row); drawUploads(id); }
        running[id] = false;
        await refreshFiles();
    }
    function addUploads(id, list) {
        const added = [...list].map(file => ({ file, state: 'waiting', percent: 0, detail: '' }));
        if (!added.length) return;
        if (!running[id]) uploads[id] = [];
        uploads[id].push(...added);
        runUploads(id);
    }

    async function deleteFile(id, name) {
        if (!await window.mantisConfirm({ title: 'Delete shared file?', message: 'The file is deleted for the whole team. This cannot be undone. Results of earlier analyses stay.', details: name, confirmText: 'Delete File', danger: true, icon: 'delete' })) return;
        try {
            const response = await fetch(`/api/staging/item?category=${encodeURIComponent(id)}&filename=${encodeURIComponent(name)}`, { method: 'DELETE' });
            const data = await response.json().catch(() => ({}));
            if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : `The server answered with an error (${response.status}).`);
            window.showNotification(`${name} was deleted.`, 'success');
        } catch (error) { window.showNotification(error instanceof TypeError ? 'The MANTIS server cannot be reached. Nothing was deleted.' : error.message, 'error'); }
        refreshFiles();
    }

    function wire(root) {
        if (wired) return;
        wired = true;
        const storeOf = target => target.closest?.('[data-store]')?.dataset.store;
        root.addEventListener('click', event => {
            const choice = event.target.closest('[data-deploy-tab]');
            if (choice) { tab = choice.dataset.deployTab; render(); return; }
            const el = event.target.closest('[data-deploy]'), id = storeOf(event.target);
            if (!el) return;
            const act = el.dataset.deploy, row = uploads[id]?.[Number(el.dataset.index)];
            if (act === 'refresh') { el.disabled = true; fetchDeploymentConfig().finally(() => { el.disabled = false; }); }
            else if (act === 'tools') window.openSettingsSection?.('analysis-tools');
            else if (act === 'delete') deleteFile(id, el.dataset.name);
            else if (act === 'cancel') row?.request?.abort();
            else if (act === 'clear') { uploads[id] = []; drawUploads(id); }
            else if (act === 'retry' || act === 'retry-all') { (act === 'retry' ? [row] : uploads[id].filter(entry => entry.state === 'failed' && !entry.final)).forEach(entry => { entry.state = 'waiting'; entry.detail = ''; }); runUploads(id); }
        });
        root.addEventListener('change', event => { if (event.target.matches('[data-store-input]')) { addUploads(storeOf(event.target), event.target.files); event.target.value = ''; } });
        ['dragenter', 'dragover', 'dragleave', 'drop'].forEach(type => root.addEventListener(type, event => {
            const zone = event.target.closest?.('.deploy-drop');
            if (!zone) return;
            event.preventDefault();
            zone.classList.toggle('dragover', type === 'dragenter' || type === 'dragover');
            if (type !== 'drop') return;
            const folders = [...event.dataTransfer.items || []].map(item => item.webkitGetAsEntry?.()).filter(entry => entry?.isDirectory).map(entry => entry.name);
            if (folders.length) window.showNotification('Folders cannot be uploaded. Drop the files in them, or a ZIP archive.', 'warning');
            addUploads(storeOf(zone), [...event.dataTransfer.files].filter(file => !folders.includes(file.name)));
        }));
    }
    document.addEventListener('mantis:user-changed', () => { Object.keys(uploads).forEach(id => { uploads[id].forEach(row => row.request?.abort()); uploads[id] = []; }); mount()?.replaceChildren(); });

    // ---- Shared files in the modules ----
    function fillSelect(select, items, empty) {
        const chosen = select.value;
        select.innerHTML = `<option value="">${items.length ? 'Choose a file from the shared storage' : empty}</option>${items.map(item => `<option value="${esc(item.ref)}">${esc(item.name)} (${item.is_dir ? 'folder' : esc(formatBytes(item.size_bytes))})</option>`).join('')}`;
        select.value = items.some(item => item.ref === chosen) ? chosen : '';
        select.hidden = !isServerMode() && !items.length;
    }

    function enhanceFeatureViews() {
        if (!deployment?.staging) return;
        const pathInput = document.getElementById('cs-local-path-input');
        if (pathInput) {
            let select = document.getElementById('cs-server-staging-select');
            if (!select) {
                select = Object.assign(document.createElement('select'), { id: 'cs-server-staging-select', className: 'hd-input shared-file-select' });
                select.setAttribute('aria-label', 'Files in the shared storage');
                pathInput.parentElement?.appendChild(select);
                select.addEventListener('change', () => {
                    if (!select.value) return;
                    pathInput.value = select.value;
                    const label = document.getElementById('cs-local-label-input');
                    if (label && !label.value) label.value = select.value.split('/').pop();
                });
            }
            fillSelect(select, deployment.staging.stealer_logs || [], 'The shared storage has no archives');
        }
        document.querySelectorAll('.bl-path-input').forEach(input => {
            const row = input.parentElement;
            let select = row.nextElementSibling?.matches('.bl-staging-select') ? row.nextElementSibling : null;
            if (!select) {
                select = Object.assign(document.createElement('select'), { className: 'hd-input shared-file-select bl-staging-select' });
                select.setAttribute('aria-label', 'Samples in the shared storage');
                row.after(select);
                select.addEventListener('change', () => { input.value = select.value; input.dispatchEvent(new Event('input', { bubbles: true })); });
                // A sample can also be chosen for the person, for example from the Malware Repository.
                input.addEventListener('input', () => { select.value = input.value; });
            }
            fillSelect(select, deployment.staging.samples || [], 'The shared storage has no samples');
            if (input.value) select.value = input.value;
        });
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', fetchDeploymentConfig);
    else fetchDeploymentConfig();

    window.DeploymentMode = { fetch: fetchDeploymentConfig, isServer: isServerMode, getState: () => deployment, enhanceFeatureViews };
})();

/* Analysis Tools installer: lives in Settings -> Analysis Tools (admin only).
 * Binary Lab and Similarity both use these tools, so the install lives in
 * Settings. Renders into #settings-analysis-tools-mount. */
(function () {
    const esc = (value) => String(value == null ? '' : value).replace(/[&<>"']/g, ch => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[ch]));

    async function request(path, options = {}) {
        const response = await fetch(`${API_BASE}${path}`, options);
        const text = await response.text();
        let data = {};
        try { data = text ? JSON.parse(text) : {}; } catch (_) { data = { detail: text }; }
        if (!response.ok) throw new Error(data.detail || `Request failed (${response.status})`);
        return data;
    }

    let toolsPollTimer = null;
    let lastData = null;

    const fmtMb = (bytes) => {
        const n = Number(bytes) || 0;
        return n >= 1024 * 1024 * 1024 ? `${(n / 1024 / 1024 / 1024).toFixed(2)} GB` : `${(n / 1024 / 1024).toFixed(1)} MB`;
    };

    const toolStatusInfo = (item) => {
        if (item.installed && item.status !== 'downloading') {
            return { label: 'Installed', cls: 'is-ready' };
        }
        switch (item.status) {
            case 'queued': return { label: 'Queued', cls: 'is-busy' };
            case 'downloading': {
                const txt = item.total ? `Downloading ${fmtMb(item.downloaded)} / ${fmtMb(item.total)}` : `Downloading ${fmtMb(item.downloaded)}`;
                return { label: txt, cls: 'is-busy' };
            }
            case 'verifying': return { label: 'Verifying checksum…', cls: 'is-busy' };
            case 'extracting': return { label: 'Extracting…', cls: 'is-busy' };
            case 'done': return { label: 'Installed', cls: 'is-ready' };
            case 'error': return { label: `Failed: ${item.error}`, cls: 'is-error' };
            default: return item.installed ? { label: 'Installed', cls: 'is-ready' } : { label: 'Not installed', cls: 'is-missing' };
        }
    };

    const toolRowHtml = (item, locked) => {
        const busy = ['downloading', 'verifying', 'extracting', 'queued'].includes(item.status);
        const st = toolStatusInfo(item);
        const bar = busy || item.status === 'error'
            ? MantisUtils.progressHtml({ percent: item.status === 'downloading' && item.total ? item.downloaded / item.total * 100 : null, state: item.status === 'error' ? 'failed' : 'running', label: st.label, detail: item.status === 'downloading' && item.total ? `${fmtMb(item.downloaded)} of ${fmtMb(item.total)}` : '' })
            : '';
        const action = (item.source === 'pinned' && !item.installed)
            ? `<button type="button" class="ai-btn ai-btn-secondary bl-tool-install" data-tool="${esc(item.id)}" ${locked ? 'disabled' : ''}><span class="material-symbols-outlined" aria-hidden="true">download</span> Install (${fmtMb(item.size)})</button>`
            : '';

        return `
            <div class="at-tool-row" data-tool-row="${esc(item.id)}">
                <div class="at-tool-top">
                    <div class="at-tool-info">
                        <strong class="at-tool-name">${esc(item.label)}</strong>
                        <span class="at-tool-meta">${esc(item.needed_by)}${item.source === 'pinned' ? ` · ${fmtMb(item.size)}` : ''}</span>
                    </div>
                    <div class="at-tool-right">
                        <span class="at-tool-status ${st.cls}">${esc(st.label)}</span>
                        ${action}
                    </div>
                </div>
                ${bar}
            </div>
        `;
    };

    const renderToolsCard = (data) => {
        const locked = !!data.running;
        const pinned = data.tools.filter(t => t.source === 'pinned');
        const missing = pinned.filter(t => !t.installed).map(t => t.id);
        const installedTotal = data.tools.filter(t => t.installed).length;
        const rows = pinned.map(t => toolRowHtml(t, locked)).join('');
        const ida = data.tools.find(t => t.source === 'user_link' || t.source === 'local_locate');
        const idaBusy = ida && ['downloading', 'extracting', 'queued'].includes(ida.status);
        const idaSt = ida ? (ida.installed && !idaBusy ? { label: 'Installed', cls: 'is-ready' } : toolStatusInfo(ida)) : null;
        const isWin = data.platform === 'windows';

        const idaBody = ida ? (isWin ? `
            <div class="at-ida-body">
                <div class="at-tool-meta">${ida.location ? `Located: <code>${esc(ida.location)}</code>` : 'Point MANTIS at your existing IDA Pro installation folder containing idat64.exe. Nothing is copied.'}</div>
                <button type="button" class="ai-btn ai-btn-secondary" id="bl-tools-ida-locate" ${locked ? 'disabled' : ''}>
                    <span class="material-symbols-outlined" aria-hidden="true">folder_open</span> ${ida.installed ? 'Change IDA Folder' : 'Locate IDA Pro Folder'}
                </button>
            </div>`
            : `
            <div class="at-ida-body at-ida-linux">
                <div class="at-tool-meta">Requires your licensed IDA Pro for Linux. Paste a personal HTTPS download URL or upload your own .zip archive.</div>
                ${idaBusy || ida.status === 'error' ? MantisUtils.progressHtml({ percent: ida.status === 'downloading' && ida.total ? ida.downloaded / ida.total * 100 : null, state: ida.status === 'error' ? 'failed' : 'running', label: idaSt.label }) : ''}
                <div class="at-ida-input-row">
                    <input id="bl-tools-ida-url" class="ak-input" type="url" placeholder="https://.../ida-pro-linux.zip" ${locked ? 'disabled' : ''}>
                    <button type="button" class="ai-btn ai-btn-secondary" id="bl-tools-ida-install" ${locked ? 'disabled' : ''}><span class="material-symbols-outlined" aria-hidden="true">download</span> Download IDA</button>
                </div>
                <div class="at-ida-input-row">
                    <input id="bl-tools-ida-file" class="at-file-input" type="file" accept=".zip,application/zip" ${locked ? 'disabled' : ''}>
                    <button type="button" class="ai-btn ai-btn-secondary" id="bl-tools-ida-upload" ${locked ? 'disabled' : ''}><span class="material-symbols-outlined" aria-hidden="true">upload</span> Upload IDA Zip</button>
                </div>
            </div>`) : '';

        return `
            <div class="at-workbench" id="bl-tools-card">
                <header class="at-header">
                    <div class="at-header-title">
                        ${window.MantisNavIcons ? window.MantisNavIcons.renderHeaderIcon(window.MantisNavIcons.forSettings('analysis-tools')) : '<span class="material-symbols-outlined page-header-icon" data-nav-icon-settings="analysis-tools" aria-hidden="true">build</span>'}
                        <div>
                            <h3>Analysis Tools</h3>
                            <p>Manage local reverse-engineering runtimes and decompilers used by Binary Analysis Lab and Sample Similarity.</p>
                        </div>
                    </div>
                    <button type="button" class="ai-btn ai-btn-primary" id="bl-tools-install-missing" ${locked || !missing.length ? 'disabled' : ''}>
                        <span class="material-symbols-outlined ${locked ? "ms-spin" : ""}" aria-hidden="true">${locked ? 'progress_activity' : 'cloud_download'}</span>
                        ${locked ? 'Installing…' : (missing.length ? `Install Missing (${missing.length})` : 'All Installed')}
                    </button>
                </header>

                <div class="at-overview" aria-label="Analysis Tools Summary">
                    <div class="at-ov-item">
                        <span class="at-ov-label">Installed Tools</span>
                        <span class="at-ov-value">${installedTotal} / ${data.tools.length}</span>
                    </div>
                    <div class="at-ov-item">
                        <span class="at-ov-label">Pending Downloads</span>
                        <span class="at-ov-value ${missing.length ? 'is-warn' : 'is-ready'}">${missing.length}</span>
                    </div>
                    <div class="at-ov-item">
                        <span class="at-ov-label">Platform</span>
                        <span class="at-ov-value">${esc(isWin ? 'Windows' : 'Linux')}</span>
                    </div>
                    <div class="at-ov-item">
                        <span class="at-ov-label">Disk Free</span>
                        <span class="at-ov-value">${fmtMb(data.disk_free)}</span>
                    </div>
                </div>

                <div class="at-list-panel">
                    ${rows}
                    ${ida ? `
                        <div class="at-tool-row" data-tool-row="ida">
                            <div class="at-tool-top">
                                <div class="at-tool-info">
                                    <strong class="at-tool-name">${esc(ida.label)}</strong>
                                    <span class="at-tool-meta">${esc(ida.needed_by || 'Headless IDA disassembly & decompilation')}</span>
                                </div>
                                <div class="at-tool-right">
                                    <span class="at-tool-status ${idaSt.cls}">${esc(idaSt.label)}</span>
                                </div>
                            </div>
                            ${idaBody}
                        </div>
                    ` : ''}
                </div>

                <div class="at-error" id="bl-tools-error" ${data.phase === 'error' ? '' : 'hidden'}>
                    ${data.phase === 'error' ? 'Install stopped with an error; inspect the failed tool row above.' : ''}
                </div>
            </div>
        `;
    };

    async function startToolsInstall(payload) {
        const err = document.getElementById('bl-tools-error');
        try {
            await request('/api/binary-lab/tools/install', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
            if (err) { err.textContent = ''; err.hidden = true; }
            await refreshToolsCard();
        } catch (e) {
            if (err) { err.textContent = e.message; err.hidden = false; }
        }
    }

    async function locateIdaFolder() {
        const err = document.getElementById('bl-tools-error');
        try {
            const currentPath = lastData?.tools?.find(t => t.id === 'ida')?.location || '';
            const current = currentPath ? currentPath.replace(/[\\/][^\\/]*$/, '') : '';
            const picked = await request(`/api/binary-lab/tools/ida-browse?initial=${encodeURIComponent(current)}`);
            if (picked.cancelled || !picked.path) return;
            const st = await request('/api/binary-lab/tools/ida-locate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ path: picked.path }) });
            if (err) { err.textContent = ''; err.hidden = true; }
            const ida = (st.tools || []).find(t => t.id === 'ida');
            window.dispatchEvent(new CustomEvent('analysis-tools-changed', { detail: { ida_path: ida?.location || '' } }));
            await refreshToolsCard();
        } catch (e) {
            if (err) { err.textContent = e.message; err.hidden = false; }
        }
    }

    async function uploadIdaZip(file) {
        const err = document.getElementById('bl-tools-error');
        const form = new FormData();
        form.append('file', file, file.name);
        try {
            const response = await fetch(`${API_BASE}/api/binary-lab/tools/ida-upload`, { method: 'POST', body: form });
            const text = await response.text();
            let data = {};
            try { data = text ? JSON.parse(text) : {}; } catch (_) { data = { detail: text }; }
            if (!response.ok) throw new Error(data.detail || `Upload failed (${response.status})`);
            if (err) { err.textContent = ''; err.hidden = true; }
            await refreshToolsCard();
        } catch (e) {
            if (err) { err.textContent = e.message; err.hidden = false; }
        }
    }

    async function refreshToolsCard() {
        clearTimeout(toolsPollTimer);
        const mount = document.getElementById('settings-analysis-tools-mount');
        if (!mount) return;
        let data;
        try { data = await request('/api/binary-lab/tools'); } catch (e) {
            mount.innerHTML = `<div class="at-workbench"><div class="at-error">${esc(e.message)}</div></div>`;
            return;
        }
        lastData = data;
        mount.innerHTML = renderToolsCard(data);
        document.querySelectorAll('.bl-tool-install').forEach(btn => btn.addEventListener('click', () => startToolsInstall({ tools: [btn.dataset.tool] })));
        document.getElementById('bl-tools-install-missing')?.addEventListener('click', () => startToolsInstall({ tools: data.tools.filter(t => t.source === 'pinned' && !t.installed).map(t => t.id) }));
        document.getElementById('bl-tools-ida-locate')?.addEventListener('click', locateIdaFolder);
        document.getElementById('bl-tools-ida-upload')?.addEventListener('click', () => {
            const file = document.getElementById('bl-tools-ida-file')?.files?.[0];
            if (!file) {
                const err = document.getElementById('bl-tools-error');
                if (err) { err.textContent = 'Choose your IDA Pro for Linux .zip first.'; err.hidden = false; }
                return;
            }
            uploadIdaZip(file);
        });
        document.getElementById('bl-tools-ida-install')?.addEventListener('click', () => {
            const url = document.getElementById('bl-tools-ida-url')?.value.trim();
            if (!url) {
                const err = document.getElementById('bl-tools-error');
                if (err) { err.textContent = 'Paste your IDA download link first.'; err.hidden = false; }
                return;
            }
            startToolsInstall({ tools: [], ida_url: url });
        });
        if (data.running) toolsPollTimer = setTimeout(refreshToolsCard, 800);
    }

    window.refreshAnalysisTools = refreshToolsCard;
})();

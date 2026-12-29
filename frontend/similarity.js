(function () {
    const API = window.location.protocol === 'file:' ? 'http://127.0.0.1:9999' : window.location.origin;
    const TABS = [
        ['similarity-dashboard', 'Overview', 'show_chart'],
        ['similarity-entities', 'Families', 'layers'],
        ['similarity-compare', 'Compare', 'balance'],
    ];
    let activeTab = 'similarity-dashboard';
    let openFamilyId = null;

    const $ = (id) => document.getElementById(id);
    const esc = (value) => String(value ?? '').replace(/[&<>"']/g, c => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
    const pct = (value) => `${Math.round(Number(value || 0))}%`;
    const when = (iso) => {
        if (!iso) return '';
        const d = new Date(iso);
        return Number.isNaN(d.getTime()) ? esc(iso) : d.toLocaleString();
    };

    function notify(message) {
        if (typeof window.showNotification === 'function') window.showNotification(message);
    }

    async function api(path, options = {}) {
        const init = { ...options, headers: { ...(options.headers || {}) } };
        if (options.body && !(options.body instanceof FormData)) {
            init.headers['Content-Type'] = 'application/json';
            init.body = JSON.stringify(options.body);
        }
        const res = await fetch(`${API}${path}`, { credentials: 'include', ...init });
        const text = await res.text();
        let data = {};
        try { data = text ? JSON.parse(text) : {}; } catch (_) { data = { detail: text }; }
        if (!res.ok) {
            const detail = Array.isArray(data.detail) ? data.detail.map(d => d.msg).join('; ') : data.detail;
            throw new Error(detail || `Request failed (${res.status})`);
        }
        return data;
    }

    // VirusTotal opt-in. Disabled (and explained) when no key is configured.
    async function vtOptIn(id, compact = false) {
        let configured = false;
        try {
            configured = !!(await api('/api/similarity/vt/status')).configured;
        } catch (_) { /* treat as not configured */ }
        const note = configured
            ? 'Adds VirusTotal labels and comments as one small profile weight. Hash lookup only; the file itself is not uploaded.'
            : 'No VirusTotal key is configured, so this is unavailable. Add one in Settings to enable it.';
        if (compact) return `<div class="sim-vt-choice ${configured ? '' : 'sim-vt-unavailable'}">
                    <label class="sim-vt-toggle"><input type="checkbox" id="${id}" ${configured ? '' : 'disabled'}>
                    <span>Check VirusTotal</span></label>
                    <span class="sim-vt-availability">${configured ? 'Optional' : 'Not configured'}</span>
                    <p>${esc(note)}</p></div>`;
        return `<label class="sim-check ${configured ? '' : 'sim-check-off'}">
                    <input type="checkbox" id="${id}" ${configured ? '' : 'disabled'}>
                    <span>Check VirusTotal</span></label>
                <p class="sim-muted sim-small">${esc(note)}</p>`;
    }

    // Poll a background ingest/compare job until it finishes.
    async function waitForJob(jobId, onTick) {
        for (;;) {
            const job = await api(`/api/similarity/jobs/${encodeURIComponent(jobId)}`);
            if (onTick) onTick(job);
            if (job.status === 'done' || job.status === 'failed' || job.status === 'error') return job;
            await new Promise(r => setTimeout(r, 800));
        }
    }

    function setPane(html) {
        const pane = $('similarity-pane');
        if (pane) pane.innerHTML = html;
        window.dispatchEvent(new Event('mantis:subtab'));
    }

    function shell(body) {
        const tabs = TABS.map(([id, label, icon]) => `
            <button class="sim-tab ${id === activeTab ? 'active' : ''}" data-sim-tab="${id}">
                <span class="material-symbols-outlined" aria-hidden="true">${icon}</span> ${label}
            </button>`).join('');
        return `
            <div class="sim-shell">
                <header class="page-header">
                    <div class="page-header-main">
                        <div class="page-header-title-row">
                            <span class="material-symbols-outlined page-header-icon" data-nav-icon-tab="similarity-dashboard" aria-hidden="true">fingerprint</span>
                            <h1 class="page-header-title">Malware Similarity</h1>
                        </div>
                        <p class="page-header-description">Compare malware families, structural features, and artifact similarity clusters.</p>
                    </div>
                </header>
                <div class="tabs-row"><nav class="mantis-tabs sim-tabs">${tabs}</nav></div>
                ${body}
            </div>`;
    }

    const LABEL_CLASS = {
        'VERY STRONG': 'hi', 'STRONG': 'hi', 'LIKELY': 'mid', 'WEAK': 'low',
        'NO MATCH': 'none', 'INSUFFICIENT EVIDENCE': 'none',
    };
    const labelBadge = (label) => `<span class="sim-badge ${LABEL_CLASS[label] || 'none'}">${esc(label || 'NO MATCH')}</span>`;

    const STATUS_TEXT = {
        EMPTY: 'No samples',
        SINGLE: 'Single sample: capped at WEAK',
        PROVISIONAL: 'Provisional: 2 samples, capped at LIKELY',
        DEVELOPING: 'Developing profile',
        ESTABLISHED: 'Established profile',
    };

    // ---------- Overview ----------
    async function renderDashboard() {
        const d = await api('/api/similarity/dashboard');
        const cards = [
            ['Families', d.families],
            ['Stored samples', d.samples],
            ['Comparisons', d.comparisons],
            ['Stored data', `${(Number(d.stored_bytes || 0) / 1024).toFixed(0)} KB`],
        ].map(([k, v]) => `<div class="sim-stat"><span>${esc(k)}</span><strong>${esc(v)}</strong></div>`).join('');
        const weights = Object.entries(d.weights || {}).map(([k, v]) =>
            `<li><span>${esc(k.replace(/_/g, ' '))}</span><span class="sim-bar"><i style="width:${v}%"></i></span><b>${v}</b></li>`).join('');
        const recent = (d.recent_comparisons || []).map(c => `
            <li><div class="sim-row" role="button" tabindex="0" data-sim-comparison="${esc(c.id)}">
                <span class="sim-row-main">${esc(c.file_name)}</span>
                ${labelBadge(c.best_label)}
                <span class="sim-muted">${when(c.created_at)}</span>
            </div></li>`).join('');
        setPane(shell(`
            <section class="sim-grid-stats">${cards}</section>
            <section class="sim-two">
                <div class="sim-card">
                    <h2>Recent comparisons</h2>
                    ${recent ? `<ul class="sim-list">${recent}</ul>` : '<p class="sim-muted">No comparisons yet. Run one from the Compare tab.</p>'}
                </div>
            </section>
            <details class="sim-card"><summary>Scoring methodology</summary>
                <p class="sim-muted">Fixed feature weights. A feature that cannot be analysed contributes zero and is shown as unavailable.</p>
                <ul class="sim-weights">${weights}</ul>
            </details>`));
    }

    // ---------- Families ----------
    async function renderFamilies() {
        const data = await api('/api/similarity/families');
        const rows = (data.families || []).map(f => `
            <li><div class="sim-row" role="button" tabindex="0" data-sim-family="${esc(f.id)}">
                <span class="sim-row-main"><strong>${esc(f.name)}</strong><small class="sim-muted">${esc(f.description || '')}</small></span>
                <span class="sim-muted">${esc(f.sample_count)} sample(s)</span>
                <span class="sim-status sim-status-${esc(String(f.status || '').toLowerCase())}">${esc(STATUS_TEXT[f.status] || f.status || '')}</span>
            </div></li>`).join('');
        setPane(shell(`
            <section class="sim-two">
                <div class="sim-card">
                    <h2>New family</h2>
                    <form id="sim-new-family" class="sim-form">
                        <label>Name <input name="name" maxlength="120" required placeholder="e.g. CobaltLoader"></label>
                        <label>Description <input name="description" maxlength="500" placeholder="Optional"></label>
                        <button class="sim-btn primary" type="submit"><span class="material-symbols-outlined" aria-hidden="true">add</span> Create family</button>
                    </form>
                </div>
                <div class="sim-card">
                    <h2>Families</h2>
                    ${rows ? `<ul class="sim-list">${rows}</ul>` : '<p class="sim-muted">No families yet. Create one, then add its samples.</p>'}
                </div>
            </section>
            <section id="sim-family-detail"></section>`));
        $('sim-new-family')?.addEventListener('submit', createFamily);
        if (openFamilyId) await renderFamilyDetail(openFamilyId);
    }

    async function createFamily(e) {
        e.preventDefault();
        const form = new FormData(e.target);
        try {
            const fam = await api('/api/similarity/families', { method: 'POST', body: { name: form.get('name'), description: form.get('description') || '' } });
            notify(`Family "${fam.name}" created`);
            openFamilyId = fam.id;
            await renderFamilies();
        } catch (err) {
            notify(err.message);
        }
    }

    async function renderFamilyDetail(id) {
        const box = $('sim-family-detail');
        if (!box) return;
        const f = await api(`/api/similarity/families/${encodeURIComponent(id)}`);
        const samples = (f.samples || []).map(s => `
            <li class="sim-row">
                <span class="sim-row-main"><code>${esc(s.file_name)}</code><small class="sim-muted">${esc(s.file_type)} · ${esc(s.file_size)} B · entropy ${esc(Number(s.entropy || 0).toFixed(2))}</small></span>
                <span class="sim-hash" title="${esc(s.sha256)}">${esc(String(s.sha256 || '').slice(0, 16))}…</span>
                <button class="sim-btn ghost" data-sim-del-sample="${esc(s.id)}" data-family="${esc(f.id)}"><span class="material-symbols-outlined" aria-hidden="true">delete</span></button>
            </li>`).join('');
        const profile = (f.profile || []).map(p => `<li><span class="sim-tier sim-tier-${esc(String(p.tier || '').toLowerCase())}">${esc(p.tier)}</span> ${esc(p.kind)} · ${esc(p.item)} <span class="sim-muted">in ${esc(p.members)} of ${esc(f.sample_count)}</span></li>`).join('');
        box.innerHTML = `
            <div class="sim-card sim-detail">
                <div class="sim-detail-head">
                    <h2>${esc(f.name)}</h2>
                    <span class="sim-status sim-status-${esc(String(f.status || '').toLowerCase())}">${esc(STATUS_TEXT[f.status] || f.status || '')}</span>
                    <button class="sim-btn ghost" data-sim-del-family="${esc(f.id)}"><span class="material-symbols-outlined" aria-hidden="true">delete</span> Delete family</button>
                </div>
                <div class="sim-two">
                    <div>
                        <h3>Add samples</h3>
                        <p class="sim-muted">Files are analysed in the background, then deleted. Only features are kept.</p>
                        <form id="sim-add-samples" class="sim-form" data-family="${esc(f.id)}">
                            <input type="file" name="files" multiple required>
                            <div data-sim-vt-slot></div>
                            <button class="sim-btn primary" type="submit"><span class="material-symbols-outlined" aria-hidden="true">upload</span> Analyse and add</button>
                        </form>
                        <div id="sim-ingest-progress" class="sim-progress"></div>
                        <h3>Samples (${(f.samples || []).length})</h3>
                        ${samples ? `<ul class="sim-list">${samples}</ul>` : '<p class="sim-muted">No samples yet.</p>'}
                    </div>
                    <div>
                        <h3>Profile</h3>
                        <p class="sim-muted">CORE items appear in most members. VARIABLE items appear in some. Thin families are not judged on single items.</p>
                        ${profile ? `<ul class="sim-plain">${profile}</ul>` : '<p class="sim-muted">Profile needs at least one sample.</p>'}
                    </div>
                </div>
            </div>`;
        $('sim-add-samples')?.addEventListener('submit', addSamples);
        const slot = document.querySelector('#sim-add-samples [data-sim-vt-slot]');
        if (slot) vtOptIn('sim-ingest-vt').then(html => { slot.innerHTML = html; });
    }

    async function addSamples(e) {
        e.preventDefault();
        const famId = e.target.dataset.family;
        const input = e.target.querySelector('input[type=file]');
        if (!input.files.length) return;
        const body = new FormData();
        for (const f of input.files) body.append('files', f, f.name);
        body.append('use_vt', e.target.querySelector('input[type=checkbox]')?.checked ? 'true' : 'false');
        const progress = $('sim-ingest-progress');
        MantisUtils.showProgress(progress, { label: 'Uploading' });
        try {
            const started = await api(`/api/similarity/families/${encodeURIComponent(famId)}/samples`, { method: 'POST', body });
            const job = await waitForJob(started.job_id, (j) => {
                if (progress) MantisUtils.showProgress(progress, { label: j.message || 'Analysing' });
            });
            if (job.status === 'failed' || job.status === 'error') throw new Error(job.error || job.message || 'Analysis failed');
            notify(job.message || 'Samples added');
            await renderFamilies();
        } catch (err) {
            progress.textContent = '';
            notify(err.message);
        }
    }

    // ---------- Compare ----------
    function renderCompare() {
        setPane(shell(`
            <section class="sim-two sim-compare-layout">
                <div class="sim-card sim-compare-card">
                    <div class="sim-compare-heading"><span class="sim-compare-icon"><span class="material-symbols-outlined" aria-hidden="true">code</span></span>
                    <div><h2>Compare a sample</h2><p class="sim-muted">Analyse a file against saved malware family profiles.</p></div></div>
                    <form id="sim-compare-form" class="sim-form">
                        <label class="sim-file-picker" for="sim-compare-file">
                            <span class="material-symbols-outlined" aria-hidden="true">upload</span>
                            <span class="sim-file-text"><strong id="sim-selected-name">Choose a sample</strong>
                            <small id="sim-selected-hint">Select a binary from your computer</small></span>
                            <span class="sim-file-browse">Browse files</span>
                        </label>
                        <input id="sim-compare-file" class="sim-file-input" type="file" name="file" required>
                        <div data-sim-vt-slot class="sim-vt-slot"></div>
                        <div class="sim-compare-footer"><span>The uploaded file is deleted after analysis; only extracted features and results are saved.</span>
                            <button class="sim-btn primary" type="submit" disabled><span class="material-symbols-outlined" aria-hidden="true">balance</span> Compare sample</button></div>
                    </form>
                    <div id="sim-compare-progress" class="sim-progress" role="status" aria-live="polite"></div>
                </div>
                <div class="sim-card sim-saved-card">
                    <h2>Saved comparisons</h2>
                    <p class="sim-muted sim-saved-lead">Open a previous result without uploading the sample again.</p>
                    <p class="sim-muted" id="sim-saved-list">Loading…</p>
                </div>
            </section>
            <section id="sim-compare-result"></section>`));
        $('sim-compare-form')?.addEventListener('submit', compareSample);
        $('sim-compare-file')?.addEventListener('change', event => {
            const file = event.target.files[0];
            $('sim-selected-name').textContent = file?.name || 'Choose a sample';
            $('sim-selected-hint').textContent = file ? `${MantisUtils.formatBytes(file.size)} · Ready to compare` : 'Select a binary from your computer';
            $('sim-compare-form').querySelector('.sim-file-picker').classList.toggle('has-file', !!file);
            $('sim-compare-form').querySelector('button[type=submit]').disabled = !file;
        });
        const cslot = document.querySelector('#sim-compare-form [data-sim-vt-slot]');
        if (cslot) vtOptIn('sim-compare-vt', true).then(html => { if (cslot.isConnected) cslot.innerHTML = html; });
        loadSavedComparisons();
    }

    async function loadSavedComparisons() {
        const box = $('sim-saved-list');
        if (!box) return;
        try {
            const data = await api('/api/similarity/comparisons?limit=20');
            const items = data.comparisons || [];
            box.outerHTML = items.length
                ? `<ul id="sim-saved-list" class="sim-list">${items.map(c => `
                    <li><div class="sim-row" role="button" tabindex="0" data-sim-comparison="${esc(c.id)}">
                        <span class="sim-row-main">${esc(c.file_name)}</span>${labelBadge(c.best_label)}
                        <span class="sim-muted">${when(c.created_at)}</span></div></li>`).join('')}</ul>`
                : '<div id="sim-saved-list" class="sim-saved-empty"><span class="material-symbols-outlined" aria-hidden="true">history</span><strong>No comparisons yet</strong><span>Compare a sample to save your first result here.</span></div>';
        } catch (err) {
            box.textContent = err.message;
        }
    }

    async function compareSample(e) {
        e.preventDefault();
        const input = e.target.querySelector('input[type=file]');
        if (!input.files.length) return;
        const ticket = ++resultTicket;
        const submit = e.target.querySelector('button[type=submit]');
        submit.disabled = true;
        const body = new FormData();
        body.append('file', input.files[0], input.files[0].name);
        body.append('use_vt', e.target.querySelector('input[type=checkbox]')?.checked ? 'true' : 'false');
        const progress = $('sim-compare-progress');
        MantisUtils.showProgress(progress, { label: 'Uploading' });
        try {
            const started = await api('/api/similarity/compare', { method: 'POST', body });
            const job = await waitForJob(started.job_id, (j) => {
                if (progress) MantisUtils.showProgress(progress, { label: j.message || 'Analysing' });
            });
            if (job.status === 'failed' || job.status === 'error') throw new Error(job.error || job.message || 'Comparison failed');
            progress.textContent = '';
            await loadSavedComparisons();
            if (ticket === resultTicket) showResult(job.result);
        } catch (err) {
            progress.textContent = '';
            progress.textContent = err.message;
        } finally {
            submit.disabled = !input.files.length;
        }
    }

    function featureRows(features) {
        return Object.entries(features || {}).map(([key, f]) => {
            if (!f.available) {
                return `<div class="sim-feat sim-feat-na"><span>${esc(f.label || key)}</span><em>Not analysed</em><span class="sim-muted">${esc(f.note || '')}</span></div>`;
            }
            return `<div class="sim-feat">
                <span>${esc(f.label || key)}</span>
                <span class="sim-bar"><i style="width:${Math.max(0, Math.min(100, Number(f.score || 0)))}%"></i></span>
                <b>${pct(f.score)}</b>
                <span class="sim-muted">${esc(f.note || '')}</span></div>`;
        }).join('');
    }

    // Per-feature evidence lists (strings, imports, ...) are shown once, under the family.
    function sharedEvidence(features) {
        const rows = Object.values(features || {})
            .filter(f => f.available && Array.isArray(f.evidence) && f.evidence.length)
            .map(f => `<li><span class="sim-muted">${esc(f.label)}:</span> ${f.evidence.slice(0, 8).map(x => `<code>${esc(x)}</code>`).join(' ')}</li>`);
        return rows.length ? `<h4>Shared evidence</h4><ul class="sim-plain">${rows.join('')}</ul>` : '';
    }

    // VT detections shown as context only. Labels never mark a match on their own.
    function vtContext(vt) {
        if (!vt || !vt.status || vt.status === 'off') return '';
        if (vt.status === 'no_key') return '<p class="sim-note">VirusTotal was not checked: no key configured.</p>';
        if (vt.status === 'not_found') return '<p class="sim-note">VirusTotal has no record of this hash.</p>';
        if (vt.status === 'rate_limited') return '<p class="sim-note">VirusTotal rate limit reached; try again later.</p>';
        if (vt.status !== 'ok') return `<p class="sim-note">VirusTotal lookup failed (${esc(vt.status)}).</p>`;
        const engines = vt.flagged != null ? `${esc(vt.flagged)} engine(s) flag this hash` : '';
        const named = vt.labels?.label || vt.labels?.name || vt.labels?.category;
        const label = named ? `Suggested label: <code>${esc(named)}</code>` : '';
        const cached = vt.cached ? ` · cached ${when(vt.fetched_at)}` : ` · fetched ${when(vt.fetched_at)}`;
        return `<div class="sim-vt">
                    <h4>VirusTotal</h4>
                    <p class="sim-muted">${[engines, label].filter(Boolean).join(' · ')}${esc(cached)}</p>
                    <p class="sim-muted sim-small">Context only. It adds one small profile weight and never marks a match alone.</p>
                </div>`;
    }

    function renderResult(r) {
        const box = $('sim-compare-result');
        if (!box || !r) return;
        const file = r.sample || {};
        const fams = (r.families || []).map(f => `
            <div class="sim-card sim-family-result">
                <div class="sim-detail-head">
                    <h3>${esc(f.name)}</h3>
                    ${labelBadge(f.label)}
                    <span class="sim-muted">evidence ${pct(f.evidence)} · ${pct((f.coverage || 0) * 100)} of weight analysed · ${esc(f.sample_count)} sample(s)</span>
                </div>
                ${f.exact_sha256_member ? '<p class="sim-note">This file is byte-identical to a stored member.</p>' : ''}
                ${f.caveat ? `<p class="sim-note sim-note-warn">${esc(f.caveat)}</p>` : ''}
                <div class="sim-features">${featureRows(f.features)}</div>
                ${sharedEvidence(f.features)}
            </div>`).join('');
        box.innerHTML = `
            <div class="sim-card">
                <div class="sim-detail-head">
                    <h2>${esc(file.file_name || '')}</h2>${labelBadge(r.best?.label || 'NO MATCH')}
                </div>
                <p class="sim-verdict">${esc(r.verdict || '')}</p>
                <p class="sim-muted">SHA256 <code>${esc(file.sha256 || '')}</code></p>
                ${vtContext(r.vt)}
            </div>
            ${fams}`;
    }

    /** The result stands below the saved comparisons, so the page goes there. */
    let resultTicket = 0;
    function showResult(r) {
        renderResult(r);
        $('sim-compare-result')?.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
    }

    async function openSavedComparison(id) {
        const ticket = ++resultTicket;
        const r = await api(`/api/similarity/comparisons/${encodeURIComponent(id)}`);
        if (ticket === resultTicket) showResult(r); // the last chosen one wins
    }

    // ---------- Routing ----------
    async function open(tab, options = {}) {
        activeTab = TABS.some(t => t[0] === tab) ? tab : 'similarity-dashboard';
        const pane = $('similarity-pane');
        if (pane) pane.style.display = 'flex';
        setPane(shell(`<div class="sim-loading"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Loading…</div>`));
        try {
            if (activeTab === 'similarity-dashboard') await renderDashboard();
            else if (activeTab === 'similarity-entities') await renderFamilies();
            else renderCompare();
        } catch (err) {
            setPane(shell(`<div class="error-card"><span class="material-symbols-outlined" aria-hidden="true">warning</span> ${esc(err.message)}</div>`));
        }
    }

    document.addEventListener('click', async (e) => {
        const tabBtn = e.target.closest('[data-sim-tab]');
        if (tabBtn) {
            const nav = document.querySelector(`.nav-item[data-tab="${tabBtn.dataset.simTab}"]`);
            if (nav) nav.click(); else open(tabBtn.dataset.simTab);
            return;
        }
        const famRow = e.target.closest('[data-sim-family]');
        if (famRow && !e.target.closest('button')) {
            openFamilyId = famRow.dataset.simFamily;
            await renderFamilies();
            return;
        }
        const delFam = e.target.closest('[data-sim-del-family]');
        if (delFam) {
            if (!await window.mantisConfirm({ title: 'Delete family', message: 'This deletes the family with its stored samples and profile.', confirmText: 'Delete', danger: true })) return;
            try {
                await api(`/api/similarity/families/${encodeURIComponent(delFam.dataset.simDelFamily)}`, { method: 'DELETE' });
                openFamilyId = null;
                notify('Family deleted');
                await renderFamilies();
            } catch (err) { notify(err.message); }
            return;
        }
        const delSample = e.target.closest('[data-sim-del-sample]');
        if (delSample) {
            if (!await window.mantisConfirm({ title: 'Remove sample', message: 'The sample is removed and the family profile is built again.', confirmText: 'Remove', danger: true })) return;
            try {
                await api(`/api/similarity/families/${encodeURIComponent(delSample.dataset.family)}/samples/${encodeURIComponent(delSample.dataset.simDelSample)}`, { method: 'DELETE' });
                notify('Sample removed');
                await renderFamilies();
            } catch (err) { notify(err.message); }
            return;
        }
        const cmp = e.target.closest('[data-sim-comparison]');
        if (cmp) {
            if (activeTab !== 'similarity-compare') {
                const nav = document.querySelector('.nav-item[data-tab="similarity-compare"]');
                if (nav) nav.click();
            }
            try { await openSavedComparison(cmp.dataset.simComparison); } catch (err) { notify(err.message); }
        }
    });

    window.openSimilarityPane = open;
})();

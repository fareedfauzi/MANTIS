/**
 * Evidence Collection in OpenDir Hunt: approved sources, the New Collection dialog, Collection History and one collection.
 * Talks only to /api/opendir/evidence/*. Collected content is never shown, opened or linked here, only its names and facts.
 * File names are written by strangers: all are escaped, and hidden direction marks in them are made visible.
 */
(() => {
    'use strict';
    const M = window.MantisUtils, O = window.IocObservations, { rows, copyBtn } = window.IocVirusTotal.ui;
    const { escapeHtml: esc, icon, badge, stateHtml, menuHtml, openModal, formatBytes, showProgress, progressHtml } = M;
    const MB = 1024 ** 2, GB = 1024 ** 3;
    const STATUS = { queued: ['Waiting', 'neutral'], running: ['Collecting', 'low'], receiving: ['Receiving files', 'low'], stopping: ['Stopping', 'medium'], paused: ['Paused', 'medium'], interrupted: ['Interrupted', 'medium'], completed: ['Completed', 'valid'], cancelled: ['Cancelled', 'neutral'], failed: ['Failed', 'critical'] };
    const OUTCOME = { pending: ['Waiting', 'neutral'], collected: ['Collected', 'valid'], duplicate: ['Duplicate', 'low'], metadata: ['Metadata only', 'neutral'], skipped: ['Skipped', 'medium'], failed: ['Failed', 'critical'] };
    const CLASSES = { unknown: 'Unknown file', evidence: 'Ordinary evidence', malware: 'Confirmed malware' };
    const active = c => ['queued', 'running', 'receiving', 'stopping'].includes(c?.status);
    const fresh = () => ({ sources: null, history: null, open: null, folder: '', expanded: new Set(), error: '', loading: false });
    let box = null, state = fresh(), turn = 0, asked = 0, timer = 0;
    const uploads = new Map(); // collection -> { files: Map(path -> File), stop, running }

    const plural = (n, one, many = `${one}s`) => `${Number(n).toLocaleString()} ${Number(n) === 1 ? one : many}`;
    const muted = text => `<span class="vtr-muted">${esc(text)}</span>`;
    const note = text => `<p class="vtr-note">${esc(text)}</p>`;
    const when = value => value ? `<span title="${esc(value)}">${esc(O.time(value))}</span>` : '';
    const compare = (a, b) => String(a ?? '').localeCompare(String(b ?? ''), undefined, { numeric: true });
    const button = (act, label, symbol, more = '', kind = 'secondary') => `<button type="button" class="sigma-btn-${kind} hd-small" data-ev="${act}" ${more}>${symbol ? icon(symbol) : ''} ${esc(label)}</button>`;
    const iconButton = (act, label, symbol, more = '') => `<button type="button" class="sgm-icon-btn" data-ev="${act}" ${more} title="${esc(label)}" aria-label="${esc(label)}">${icon(symbol)}</button>`;
    const item = (act, label, symbol, more = '') => `<button type="button" data-ev="${act}" ${more}>${icon(symbol)} ${esc(label)}</button>`;
    const head = (title, text, extra = '') => `<div class="infra-head"><div><h4>${esc(title)}</h4>${text ? note(text) : ''}</div>${extra}</div>`;
    const notice = (symbol, title, text, tone = '') => `<div class="infra-notice ${tone}">${icon(symbol)}<p><strong>${esc(title)}</strong> ${esc(text)}</p></div>`;
    const empty = (kind, title, text, extra) => `<div class="infra-empty">${stateHtml(kind, title, text, extra)}</div>`;
    const toast = (text, kind) => window.showNotification?.(text, kind);
    /** A name can hold marks that turn its order around, so that "exe.txt" ends in reality with .exe. */
    const safe = text => esc(text).replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, c => `<mark class="ev-mark" title="Hidden mark that changes the reading direction">U+${c.charCodeAt(0).toString(16).toUpperCase()}</mark>`);
    const flat = text => String(text ?? '').replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, c => `[U+${c.charCodeAt(0).toString(16).toUpperCase()}]`);
    const field = (label, control) => `<label class="od-field"><span>${esc(label)}</span>${control}</label>`;
    const error = '<p class="cm-error" role="alert" hidden></p>';

    async function api(path, method = 'GET', body) {
        const mine = turn;
        let response;
        try {
            response = await fetch(`/api/opendir/evidence${path}`, { method, credentials: 'same-origin', ...(body === undefined ? {} : body instanceof Blob ? { body, headers: { 'Content-Type': 'application/octet-stream' } } : { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }) });
        } catch { throw new Error('MANTIS could not be reached. Check that it is running, then try again.'); }
        const data = await response.json().catch(() => ({}));
        if (mine !== turn) throw new Error('signed out');
        if (response.ok) return data;
        const detail = data.detail;
        throw new Error(typeof detail === 'string' ? detail : Array.isArray(detail) ? detail.map(d => d.msg).join(' ') : `The request failed (HTTP ${response.status}).`);
    }

    // ---- Overview: history and sources ----
    const HISTORY = {
        many: 'collections', always: true, heads: ['Collection', 'Files', 'Size', 'Duplicates', 'Failed', 'Status', 'Case', 'Started', 'Actions'],
        text: c => [c.name, c.id, c.source.name, c.owner, c.mode_label, ...c.cases.flatMap(k => [k.case_id, k.name])].join(' '),
        filters: [{ key: 'source', label: 'Sources', of: c => [c.source.name] }, { key: 'mode', label: 'Modes', of: c => [c.mode_label] }, { key: 'status', label: 'States', of: c => [STATUS[c.status]?.[0] || c.status] }, { key: 'owner', label: 'Owners', of: c => [c.owner] }],
        sort: { newest: ['Newest', (a, b) => compare(b.created_at, a.created_at)], name: ['Name', (a, b) => compare(a.name, b.name)], files: ['Number of files', (a, b) => b.counts.total - a.counts.total], size: ['Size', (a, b) => b.counts.bytes - a.counts.bytes], failed: ['Failed files', (a, b) => b.counts.failed - a.counts.failed] },
        date: c => c.created_at.slice(0, 10),
        row: c => { const [label, tone] = STATUS[c.status] || [c.status, 'neutral']; return `<tr><td class="infra-kind"><button type="button" class="ti-linkbtn ev-name" data-ev="open" data-id="${esc(c.id)}">${safe(c.name)}</button><small>${esc(c.mode_label)}, ${safe(c.source.name)}${c.restricted ? ', restricted' : ''}</small></td>
            <td>${c.counts.total.toLocaleString()}${c.counts.pending ? `<small>${c.counts.pending.toLocaleString()} remaining</small>` : ''}</td><td>${esc(formatBytes(c.counts.bytes))}</td><td>${c.counts.duplicate || muted('0')}</td><td>${c.counts.failed || muted('0')}</td><td>${badge(tone, label)}</td>
            <td>${c.cases.length ? c.cases.slice(0, 2).map(k => `<button type="button" class="ti-linkbtn hd-mono" data-ev="case-open" data-id="${k.id}" title="${esc(k.name)}">${esc(k.case_id)}</button>`).join('<br>') + (c.cases.length > 2 ? `<small>${c.cases.length - 2} more</small>` : '') : muted('None')}</td><td>${when(c.created_at)}<small>${esc(c.owner)}</small></td>
            <td><div class="sgm-row-actions">${iconButton('open', 'Open collection', 'visibility', `data-id="${esc(c.id)}"`)}${active(c) ? iconButton('cancel', 'Cancel collection', 'cancel', `data-id="${esc(c.id)}"`) : iconButton('delete', 'Delete collection', 'delete', `data-id="${esc(c.id)}"`)}</div></td></tr>`; },
    };
    function overview() {
        const { items: sources, may_approve: may, shared } = state.sources, list = state.history;
        const approved = sources.length ? `<ul class="ev-sources">${sources.map(s => `<li>${icon(s.kind === 'share' ? 'folder_managed' : 'folder_open')}<div><strong>${safe(s.name)}</strong>${s.path ? `<code>${safe(s.path)}</code>` : ''}<small>${esc(s.kind_label)}. Approved by ${esc(s.approved_by)}, ${esc(O.time(s.approved_at))}${s.team ? '. For all analysts' : ''}${s.note ? `. ${esc(s.note)}` : ''}</small></div>${s.restricted ? badge('medium', 'Restricted', 'Its files and hashes stay in Evidence Collection') : ''}${s.available ? '' : badge('critical', 'Not available')}
                ${button('collect', 'Collect', 'add', `data-id="${esc(s.id)}"${s.available ? '' : ' disabled'}`)}${may || !shared ? iconButton('revoke', 'End approval', 'link_off', `data-id="${esc(s.id)}" data-name="${esc(s.name)}"`) : ''}</li>`).join('')}</ul>`
            : note(may ? 'No folder is approved. Approve a local folder, a mounted share or a research repository to collect from it. Uploads need no approval.' : 'No folder is approved for you. On a Team Server an administrator approves folders. You can upload files.');
        return `<div class="infra-pane">
            <section class="sigma-panel" style="padding:10px 12px;margin-bottom:12px;">
                <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;">
                    <input type="search" id="ev-global-q" class="hd-input" placeholder="Search files or hashes across all your collections" aria-label="Search files across collections" style="flex:1;min-width:200px;">
                    <input type="number" id="ev-global-min" class="hd-input" placeholder="Min bytes" aria-label="Minimum bytes" min="0" style="max-width:110px;">
                    <input type="number" id="ev-global-max" class="hd-input" placeholder="Max bytes" aria-label="Maximum bytes" min="0" style="max-width:110px;">
                    <input type="date" id="ev-global-from" class="hd-input" aria-label="Collected from date" style="max-width:145px;">
                    <input type="date" id="ev-global-to" class="hd-input" aria-label="Collected to date" style="max-width:145px;">
                    ${button('global-search', 'Search Files', 'search')}
                </div>
                <div id="ev-global-results" style="margin-top:8px;"></div>
            </section>
            <section>${head('Collection History', 'Files and folders from sources that you approved. Each file is stored under its hash and is never opened or run.')}
            ${list.length ? O.grid('ev-history', list, HISTORY) : empty('empty', 'No collections', 'Choose an approved source or upload files, choose what to collect, and start.', button('new', 'New Collection', 'add'))}</section>
            <details class="od-group"${sources.length && sources.length < 4 || !list.length ? ' open' : ''}><summary><strong>Approved sources</strong> <span>${sources.length}</span></summary><div class="infra-pane">${approved}${may ? `<div>${button('approve', 'Approve Folder', 'add')}</div>` : ''}</div></details></div>`;
    }

    // ---- One collection ----
    const inFolder = (file, folder) => !folder || file.path.startsWith(`${folder}/`);
    const FILE = {
        many: 'files', always: true, sizes: [50, 100, 250], heads: ['File', 'Type', 'Size', 'SHA-256', 'Result', ''],
        text: f => [f.path, f.sha256, f.md5, f.sha1, f.file_type, f.reason].join(' '),
        filters: [{ key: 'status', label: 'Results', of: f => [(OUTCOME[f.status] || [f.status])[0]] }, { key: 'type', label: 'Types', of: f => [f.file_type || 'Unknown'] }, { key: 'class', label: 'Classes', of: f => [CLASSES[f.classification]] }],
        sort: { path: ['Path', (a, b) => compare(a.path, b.path)], size: ['Size', (a, b) => (b.size ?? -1) - (a.size ?? -1)], type: ['Type', (a, b) => compare(a.file_type, b.file_type)], result: ['Result', (a, b) => compare(a.status, b.status)] },
        row: (f, toggle) => {
            const [label, tone] = OUTCOME[f.status] || [f.status, 'neutral'], cut = f.path.lastIndexOf('/', f.path.length - 2), where = `data-id="${f.id}"`;
            const menu = [f.stored ? item('triage', 'Static Facts', 'troubleshoot', where) : '', f.stored && !f.restricted ? item('lab', 'Open in Malware Analysis', 'memory', where) : '', f.sha256 && !f.restricted ? item('lookup', 'Look Up Hash in IOC Search', 'search', where) : '',
                !f.restricted && f.status !== 'skipped' && f.status !== 'failed' && f.status !== 'pending' ? item('case-file', 'Add to Case', 'work_outline', where) : '', f.stored ? item('classify', 'Change Class', 'label', where) : '',
                f.stored && !f.restricted ? item('repository', 'Add to Malware Repository', 'inventory_2', where) + item('download', 'Download Protected ZIP', 'download', where) : ''].join('');
            return `<tr><td class="infra-kind"><div class="od-first">${toggle}<div class="ev-file">${safe(f.name)}${cut > 0 && state.open.settings.keep_structure ? `<small>${safe(f.path.slice(0, cut))}</small>` : ''}</div></div></td><td>${esc(f.file_type) || muted('Unknown')}</td><td>${f.size == null ? muted('Unknown') : esc(formatBytes(f.size))}</td>
                <td>${f.sha256 ? `<span class="tfx-value"><code title="${esc(f.sha256)}">${esc(f.sha256.slice(0, 12))}…</code>${copyBtn(f.sha256, 'SHA-256')}</span>` : muted('None')}</td><td>${badge(tone, label)}${f.reason ? `<small>${esc(f.reason)}</small>` : f.classification !== 'unknown' ? `<small>${esc(CLASSES[f.classification])}</small>` : ''}</td><td>${menu ? menuHtml(menu, `Actions for ${flat(f.name)}`) : ''}</td></tr>`;
        },
        detail: f => { const first = f.duplicate_of && state.open.files.find(x => x.id === f.duplicate_of), t = f.triage;
            return `<div class="infra-detail">${rows([['Path in the source', { html: `<code>${safe(f.path)}</code>` }], ['Type', f.file_type], ['Size', f.size == null ? '' : formatBytes(f.size)], ['SHA-256', f.sha256, true], ['SHA-1', f.sha1, true], ['MD5', f.md5, true], ['Class', f.stored ? CLASSES[f.classification] : ''], ['Same content as', f.duplicate_of ? first ? { html: safe(first.path) } : 'A file of an earlier collection of yours' : ''], ['Modified in the source', O.time(f.modified)], ['Processed', O.time(f.collected_at)], ['Reported reference', f.reference],
                ['Static facts', t ? t.error || [`${t.format} format`, `entropy ${t.entropy}`, t.sections ? plural(t.sections, 'section') : '', t.imports ? plural(t.imports, 'import') : '', ...(t.notes || [])].filter(Boolean).join(', ') : ''], ['Handling', state.open.restricted ? 'Restricted. The file and its hashes stay in this collection.' : '']])}</div>`; },
    };
    function tree(files) {
        const folders = new Map([['', { count: 0, size: 0, below: [] }]]);
        for (const f of files) {
            const parts = f.path.split('/').filter(Boolean).slice(0, f.path.endsWith('/') ? undefined : -1);
            let path = '';
            const add = p => { const n = folders.get(p); if (!f.path.endsWith('/')) { n.count += 1; n.size += f.size || 0; } };
            add('');
            for (const part of parts) {
                const next = path ? `${path}/${part}` : part;
                if (!folders.has(next)) { folders.set(next, { count: 0, size: 0, below: [] }); folders.get(path).below.push(next); }
                path = next; add(path);
            }
        }
        if (folders.size < 2) return '';
        const branch = path => { const n = folders.get(path), open = !path || state.expanded.has(path), name = path ? path.slice(path.lastIndexOf('/') + 1) : 'All files', below = n.below.sort(compare);
            return `<li><div class="ev-branch${path === state.folder ? ' is-on' : ''}">${path && below.length ? `<button type="button" class="ev-twist" data-ev="expand" data-path="${esc(path)}" aria-expanded="${open}" aria-label="${open ? 'Close' : 'Open'} ${esc(name)}">${icon('chevron_right')}</button>` : '<span class="ev-twist"></span>'}
                <button type="button" class="ev-folder" data-ev="folder" data-path="${esc(path)}" aria-pressed="${path === state.folder}" title="${esc(path || 'All files')}">${icon(path ? open && below.length ? 'folder_open' : 'folder' : 'inventory_2')}<span>${safe(name)}</span><small>${n.count.toLocaleString()}</small></button></div>${open && below.length ? `<ul>${below.map(branch).join('')}</ul>` : ''}</li>`; };
        return `<nav class="ev-tree dark-scroll" aria-label="Folders of the collection"><ul>${branch('')}</ul></nav>`;
    }
    function progress(c) {
        const n = c.counts, all = n.bytes + n.pending_bytes;
        const running = uploads.get(c.id)?.running;
        return { percent: n.total ? (all ? n.bytes / all : n.processed / n.total) * 100 : null, label: STATUS[c.status][0], detail: `${n.processed.toLocaleString()} of ${plural(n.total, 'file')}, ${n.pending.toLocaleString()} remaining`, meta: `${formatBytes(n.bytes)} processed${c.status === 'receiving' && !running ? ', no files arrive' : ''}` };
    }
    const facts = c => { const n = c.counts, fact = (label, value, title) => `<div title="${esc(title)}"><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`;
        return `${fact('Files', n.total.toLocaleString(), 'Entries of the approved scope')}${n.metadata ? fact('Metadata only', n.metadata.toLocaleString(), 'Recorded without their content') : fact('Collected', n.collected.toLocaleString(), 'Stored files with new content')}${fact('Duplicates', n.duplicate.toLocaleString(), 'The same content is stored once. Name and path are kept')}${fact('Skipped', n.skipped.toLocaleString(), 'Left out by a limit or a rule')}${fact('Failed', n.failed.toLocaleString(), 'Could not be read or stored')}${fact('Size', formatBytes(n.bytes), 'Size of all collected files')}`; };
    const reasons = files => { const out = new Map(); for (const f of files) if (f.reason && !f.path.endsWith('/')) { const key = `${(OUTCOME[f.status] || [f.status])[0]}: ${f.reason}`; out.set(key, (out.get(key) || 0) + 1); } return [...out].sort((a, b) => b[1] - a[1]); };
    function page() {
        const c = state.open, [label, tone] = STATUS[c.status] || [c.status, 'neutral'], where = `data-id="${esc(c.id)}"`, going = active(c), resumable = ['paused', 'interrupted'].includes(c.status), s = c.settings;
        const from = c.source.kind, folderSource = ['local', 'share', 'repository'].includes(from), files = c.files, shown = files.filter(f => inFolder(f, state.folder)), left = reasons(files);
        const hollow = files.filter(f => f.path.endsWith('/')).length, limits = [...c.limitations, ...(hollow ? [`${plural(hollow, 'folder is', 'folders are')} empty.`] : []), ...(c.unchanged ? [`${plural(c.unchanged, 'file was', 'files were')} not taken again, because an earlier collection already has ${c.unchanged === 1 ? 'it' : 'them'} with the same path, size and time.`] : [])];
        const branches = s.keep_structure ? tree(files) : '';
        const main = c.status === 'receiving' && !uploads.get(c.id)?.running ? button('finish', 'Finish With Received Files', 'check', where) : '';
        return `<div class="od-tools">${button('back', 'Back', 'arrow_back')}<span class="od-space"></span>${main}${going && c.status !== 'stopping' ? button('pause', 'Pause', 'pause', where) + button('cancel', 'Cancel', 'cancel', where) : ''}${resumable ? button('resume', 'Resume', 'play_arrow', where) + button('cancel', 'Cancel', 'cancel', where) : ''}
                ${going || resumable ? '' : `${c.counts.metadata && folderSource ? button('contents', 'Collect Contents', 'download', where) : ''}${button('verify', 'Verify Integrity', 'security', where)}${button('case', 'Add to Case', 'work_outline', where)}${c.restricted ? '' : button('manifest', 'Export Manifest', 'download', where)}${iconButton('delete', 'Delete collection', 'delete', where)}`}</div>
            <div class="infra-seed"><div class="infra-seed-title"><strong class="ev-title">${safe(c.name)}</strong>${badge(tone, label)}${c.restricted ? badge('medium', 'Restricted', 'Files, names and hashes stay in this collection') : ''}</div><p class="ev-under">${esc(c.mode_label)} from ${safe(c.source.name)}${c.scope.folder ? `, folder <code>${safe(c.scope.folder)}</code>` : ''}. ${esc(O.time(c.created_at))}, ${esc(c.owner)}.${c.cases.length ? ` In ${c.cases.map(k => `<button type="button" class="ti-linkbtn" data-ev="case-open" data-id="${k.id}">${esc(k.case_id)} ${esc(k.name)}</button>`).join(', ')}.` : ''}</p></div>
            <div id="ev-verify-result"></div>
            ${c.retention_cue?.past_due ? notice('info', 'Retention note:', c.retention_cue.message) : ''}
            ${going || resumable ? `<div class="ev-progress" data-ev-progress>${progressHtml({ ...progress(c), state: resumable ? 'cancelled' : 'running' })}</div>` : ''}${c.error ? notice('error', resumable ? 'The collection stopped.' : 'Problem:', c.error, 'is-loud') : ''}
            <dl class="od-metrics ev-metrics" data-ev-facts>${facts(c)}</dl>
            ${left.length ? `<details class="od-group"${c.counts.failed ? ' open' : ''}><summary><strong>Not collected</strong> <span>${(c.counts.skipped + c.counts.failed).toLocaleString()}</span></summary><div class="infra-pane"><ul class="infra-list">${left.map(([text, n]) => `<li>${esc(text)} ${muted(plural(n, 'file'))}</li>`).join('')}</ul></div></details>` : ''}
            ${files.length ? `<div class="ev-body${branches ? ' has-tree' : ''}">${branches}<section>${O.grid(`ev-files-${c.id}-${state.folder}`, shown, FILE) || note('This folder has no files.')}</section></div>` : empty('empty', 'No new files', limits[0] || 'The scope has no files.')}
            <details class="od-group"><summary><strong>Scope, limits and handling</strong></summary><div class="infra-pane">${rows([['Collection ID', c.id, true], ['Source', `${c.source.name}. ${c.source.label}`], ['Scope', c.scope.folder ? `Folder ${c.scope.folder}` : c.scope.selected ? plural(c.scope.selected, 'selected file') : from === 'opendir' ? 'Names in the saved listing' : 'Everything below the approved source'], ['Started', O.time(c.created_at)], ['Ended', O.time(c.finished_at)],
                ['Limits', `${formatBytes(s.max_total)} in total, ${formatBytes(s.max_file)} for one file, ${plural(s.max_files, 'file')}`], ['Hashes', s.sha256 ? 'SHA-256, SHA-1 and MD5' : 'Not calculated'], ['Static facts', s.triage ? 'Read for every file' : 'Only on request'], ['Handling note', c.note], ['Stored new', formatBytes(c.counts.new_bytes)]])}${limits.length ? `<ul class="infra-list">${limits.map(t => `<li>${esc(t)}</li>`).join('')}</ul>` : ''}</div></details>`;
    }

    // ---- Page ----
    function render() {
        if (!box?.isConnected) return;
        box.innerHTML = state.error ? empty('error', 'The collections could not be loaded', state.error, button('retry', 'Try Again', 'refresh')) : state.loading ? stateHtml('loading', 'Loading') : state.open ? `<div class="infra-pane">${page()}</div>` : overview();
    }
    async function load(work, quiet = false) {
        const mine = ++asked;
        clearTimeout(timer);
        state.error = '';
        if (!quiet) { state.loading = true; render(); }
        try { const apply = await work(); if (mine !== asked) return; apply(); } catch (problem) { if (mine !== asked || problem.message === 'signed out') return; state.error = problem.message; }
        state.loading = false;
        render();
        watch();
    }
    const home = quiet => load(async () => { const [sources, history] = await Promise.all([api('/sources'), api('/collections')]); return () => { state.sources = sources; state.history = history.items; }; }, quiet);
    const openOne = (id, quiet = false) => load(async () => { const found = await api(`/collections/${id}`); return () => {
        if (state.open?.id !== id) { state.folder = ''; state.expanded = new Set(found.files.map(f => f.path.split('/')[0]).filter((p, i, all) => all.indexOf(p) === i).slice(0, 3)); }
        state.open = found;
    }; }, quiet);
    const reload = quiet => state.open ? openOne(state.open.id, quiet) : home(quiet);
    /** Updates only the numbers while files arrive, so that the page can be used meanwhile. */
    function watch() {
        clearTimeout(timer);
        const id = state.open && active(state.open) ? state.open.id : '';
        if (state.error || !id && (state.open || !state.history?.some(active))) return;
        timer = setTimeout(async () => {
            if (!box?.isConnected || box.closest('[style*="display: none"]') || box.querySelector('.hd-menu[open]')) return watch();
            if (!id) return home(true);
            const mine = asked;
            try {
                const now = await api(`/collections/${id}?files=false`);
                if (mine !== asked || state.open?.id !== id) return;
                if (now.status !== state.open.status) return openOne(id, true);
                Object.assign(state.open, now);
                const bar = box.querySelector('[data-ev-progress]');
                if (bar) showProgress(bar, progress(now));
                box.querySelector('[data-ev-facts]').innerHTML = facts(now);
            } catch { /* the next round tries again */ }
            watch();
        }, 1200);
    }

    // ---- Uploads ----
    async function send(id, list) {
        const job = uploads.get(id);
        if (!job || job.running) return;
        job.running = true; job.stop = false;
        let missing = 0;
        for (const entry of list) {
            if (job.stop) break;
            const file = job.files.get(entry.path);
            if (!file) { missing += 1; continue; }
            try {
                const answer = await api(`/collections/${id}/files/${entry.id}`, 'PUT', file.slice());
                if (answer.collection !== 'receiving') break;
            } catch (problem) { if (problem.message === 'signed out') return; job.problem = problem.message; if (/could not be reached/.test(problem.message)) break; }
        }
        job.running = false;
        if (job.stop) return;
        if (missing) toast(`${plural(missing, 'file was', 'files were')} not selected again.`, 'error');
        try { await api(`/collections/${id}/finish`, 'POST'); } catch { /* paused or cancelled meanwhile */ }
        uploads.delete(id);
        if (box?.isConnected) reload(true);
    }
    window.addEventListener('beforeunload', event => { if ([...uploads.values()].some(j => j.running)) event.preventDefault(); });
    const pathOf = file => file.webkitRelativePath || file.name;

    // ---- Dialogs ----
    const { button: formButton, submit } = window.CaseTools;
    const dialog = options => { const modal = openModal(options); modal.classList.add('od-modal', 'ev-modal'); modal.setAttribute('data-ai-withheld', ''); return modal; };
    const check = (name, label, text, on = false, more = '') => `<label class="od-choice"><input type="checkbox" name="${name}"${on ? ' checked' : ''} ${more}><span>${esc(label)}${text ? `<small>${esc(text)}</small>` : ''}</span></label>`;

    function approveDialog(then) {
        const { shared, kinds } = state.sources;
        const modal = dialog({ title: 'Approve Folder', body: `${error}${field('Full path of the folder', '<input class="hd-input hd-mono" name="path" maxlength="2048" autocomplete="off" spellcheck="false" autofocus>')}${note(`A folder on the computer that runs MANTIS. Mount a network share first. Whole drives, system folders and the folder of MANTIS are refused.`)}
            <div class="ev-pair">${field('Kind', `<select class="hd-input" name="kind">${Object.entries(kinds).map(([k, l]) => `<option value="${k}">${esc(l)}</option>`).join('')}</select>`)}${field('Name, optional', '<input class="hd-input" name="name" maxlength="120">')}</div>
            ${field('Handling or retention note, optional', '<input class="hd-input" name="note" maxlength="1000" placeholder="For example: delete after the case is closed">')}
            ${check('restricted', 'Restricted source', 'Files, names and hashes stay in Evidence Collection: no manifest export, download, Malware Analysis, IOC Search or Malware Repository.')}${shared ? check('team', 'For all analysts of this server', 'Without this, only you can collect from the folder. Collections stay private to the person who starts them.') : ''}
            ${check('approve', 'I am authorized to collect evidence from this folder', 'MANTIS reads only this folder and what is below it. It follows no links.')}`, footer: `${formButton('Cancel', '', 'data-modal-close')}${formButton('Approve Folder', 'check', 'data-save', 'primary')}` });
        const get = name => modal.querySelector(`[name="${name}"]`);
        modal.querySelector('[data-save]').addEventListener('click', event => submit(modal, event.currentTarget, async () => {
            if (!get('path').value.trim()) throw new Error('Enter the full path of the folder.');
            if (!get('approve').checked) throw new Error('Confirm that you are authorized to collect from this folder.');
            const made = await api('/sources', 'POST', { path: get('path').value, kind: get('kind').value, name: get('name').value, note: get('note').value, restricted: get('restricted').checked, team: Boolean(get('team')?.checked), approve: true });
            modal.mantisClose(true); toast('Folder approved.');
            state.sources = await api('/sources');
            then ? then(made.id) : home(true);
        }));
    }

    const MODE_TEXT = { selected: ['Selected files', 'Choose single files'], folder: ['Entire folder', 'One folder with everything below it'], metadata: ['Metadata only', 'Names, sizes and hashes without storing content'], automatic: ['Automatic', 'Everything in the source that is new or changed since your last collection'] };
    /** given: { source, mode, manifest } where manifest is a metadata collection whose files can be chosen. */
    async function newDialog(given = {}) {
        if (!state.sources) { try { state.sources = await api('/sources'); } catch (problem) { return toast(problem.message, 'error'); } }
        const { items, may_approve: may, defaults, maximum } = state.sources, ready = items.filter(s => s.available), { manifest } = given;
        const form = { source: given.source || ready[0]?.id || 'upload', mode: given.mode || '', path: '', level: null, chosen: new Set(), files: [], samples: null };
        const modal = dialog({ title: manifest ? 'Collect Contents' : 'New Collection', body: `${error}
            ${manifest ? note(`Choose files of the manifest "${manifest.name}". MANTIS reads them again from ${manifest.source.name}.`) : `<div class="ev-pick-source">${field('Source', `<select class="hd-input" name="source"></select>`)}${may ? formButton('Approve Folder', 'add', 'data-approve') : ''}</div>`}
            <div data-mode></div><div data-scope></div>
            <div class="ev-pair">${field('Name, optional', '<input class="hd-input" name="name" maxlength="200" autocomplete="off">')}<div class="od-field"><span>Case, optional</span><div data-case></div></div></div>
            <details class="ev-more"><summary>Advanced Settings</summary><div><div class="ev-pair ev-three">${field(`Total size in MB, up to ${(maximum.max_total / MB).toLocaleString()}`, `<input class="hd-input" type="number" name="max_total" min="1" max="${maximum.max_total / MB}" value="${defaults.max_total / MB}">`)}${field(`One file in MB, up to ${maximum.max_file / MB}`, `<input class="hd-input" type="number" name="max_file" min="1" max="${maximum.max_file / MB}" value="${defaults.max_file / MB}">`)}${field(`Number of files, up to ${maximum.max_files.toLocaleString()}`, `<input class="hd-input" type="number" name="max_files" min="1" max="${maximum.max_files}" value="${defaults.max_files}">`)}</div>
                ${check('skip_duplicates', 'Skip duplicate files', 'Content that you already collected is marked as duplicate. It is stored once in any case.', true)}${check('keep_structure', 'Preserve folder structure', '', true)}${check('sha256', 'Calculate SHA-256', '', true)}${check('triage', 'Read static facts', 'Reads headers of programs on this computer. No file is run or sent anywhere.')}</div></details>
            <div data-confirm></div>`, footer: `${formButton('Cancel', '', 'data-modal-close')}${formButton('Start Collection', 'play_arrow', 'data-start', 'primary')}` });
        const at = selector => modal.querySelector(selector), get = name => at(`[name="${name}"]`);
        const picker = window.CaseTools.caseSelect(at('[data-case]'));
        const approved = () => items.find(s => s.id === form.source) || state.sources.items.find(s => s.id === form.source);
        const modes = () => form.source === 'upload' ? ['selected', 'folder', 'metadata'] : form.source === 'malware_repository' ? ['selected'] : ['selected', 'folder', 'metadata', 'automatic'];
        const total = () => {
            const upload = form.source === 'upload', size = upload ? form.files.reduce((n, f) => n + f.size, 0) : [...form.chosen].reduce((n, p) => n + (form.sizes?.get(p) || 0), 0), n = upload ? form.files.length : form.chosen.size;
            return n ? `${plural(n, 'file')}, ${formatBytes(size)}` : 'Nothing selected';
        };
        const scopeText = () => form.source === 'upload' ? total() : form.source === 'malware_repository' || form.mode === 'selected' ? total() : form.mode === 'automatic' ? `Everything below "${approved()?.name}"` : form.path ? `Folder ${form.path} and everything below it` : `Everything below "${approved()?.name}"`;
        const drawConfirm = () => { at('[data-confirm]').innerHTML = `<div class="ev-confirm"><p><span>Scope</span> ${esc(scopeText())}</p>${check('approve', form.source === 'upload' ? 'I am authorized to keep these files as evidence' : 'I approve this source and scope', '')}</div>`; };
        const picks = list => `<div class="ev-picks dark-scroll" role="group" aria-label="Files">${list}</div>`;
        const pick = (value, name, size, extra = '') => `<label class="ev-pick"><input type="checkbox" data-pick value="${esc(value)}"${form.chosen.has(value) ? ' checked' : ''}><span>${safe(name)}${extra}</span><small>${size == null ? '' : esc(formatBytes(size))}</small></label>`;
        async function drawScope() {
            const out = at('[data-scope]'), { source, mode } = form;
            const current = () => modal.isConnected && form.source === source && form.mode === mode;
            form.sizes ||= new Map();
            get('sha256').disabled = mode !== 'metadata' || source === 'upload';
            get('sha256').checked = source !== 'upload' || mode !== 'metadata';
            get('triage').disabled = mode === 'metadata'; if (mode === 'metadata') get('triage').checked = false;
            if (manifest) {
                const files = manifest.files.filter(f => f.status === 'metadata');
                files.forEach(f => form.sizes.set(f.path, f.size || 0));
                out.innerHTML = `<div class="ev-crumbs"><button type="button" class="ti-linkbtn" data-all>Select all</button></div>${picks(files.slice(0, 2000).map(f => pick(f.path, f.path, f.size)).join(''))}`;
            } else if (source === 'upload') {
                const folder = mode !== 'selected';
                out.innerHTML = `<div class="ev-drop"><p>${icon(folder ? 'folder_open' : 'upload_file')} <strong>${esc(total())}</strong></p><div>${folder ? formButton('Choose Folder', '', 'data-choose="folder"') : ''}${formButton('Choose Files', '', 'data-choose="files"')}</div><small>${mode === 'metadata' ? 'Only names and sizes are sent to MANTIS.' : 'Files are sent to MANTIS after you start. Archives are not unpacked.'}</small><input type="file" multiple hidden data-input="files"><input type="file" webkitdirectory hidden data-input="folder"></div>`;
            } else if (source === 'malware_repository') {
                out.innerHTML = `${field('Search samples', '<input class="hd-input" data-samples maxlength="200" placeholder="Name, hash, family or tag" autocomplete="off">')}<div data-found>${stateHtml('loading', 'Loading samples')}</div>`;
                samples('');
            } else if (mode === 'automatic') {
                out.innerHTML = notice('sync', 'One approval for the whole source.', 'MANTIS goes through the folder once and takes every file that you do not have yet, within the limits. It does not watch the folder afterwards.');
            } else {
                out.innerHTML = stateHtml('loading', 'Reading folder');
                let level;
                try { level = await api(`/sources/${source}/entries?path=${encodeURIComponent(form.path)}`); } catch (problem) { if (current()) out.innerHTML = notice('error', 'The folder could not be read.', problem.message); return; }
                if (!current() || level.path !== form.path) return;
                level.items.forEach(i => form.sizes.set(i.path, i.size || 0));
                const parts = form.path ? form.path.split('/') : [], many = level.items.filter(i => !i.folder && !i.link).length;
                out.innerHTML = `<div class="ev-crumbs"><button type="button" class="ti-linkbtn" data-go="">${safe(approved()?.name || 'Source')}</button>${parts.map((p, i) => `<span>/</span><button type="button" class="ti-linkbtn" data-go="${esc(parts.slice(0, i + 1).join('/'))}">${safe(p)}</button>`).join('')}${mode === 'selected' && many ? '<span class="od-space"></span><button type="button" class="ti-linkbtn" data-all>Select all here</button>' : ''}</div>
                    ${level.items.length ? picks(level.items.map(i => i.folder ? `<button type="button" class="ev-pick" data-go="${esc(i.path)}">${icon('folder')}<span>${safe(i.name)}</span>${icon('chevron_right')}</button>` : i.link ? `<div class="ev-pick is-off">${icon('link_off')}<span>${safe(i.name)}</span><small>Link, not followed</small></div>` : mode === 'selected' ? pick(i.path, i.name, i.size) : `<div class="ev-pick is-plain">${icon('draft')}<span>${safe(i.name)}</span><small>${esc(formatBytes(i.size))}</small></div>`).join('')) : note('This folder is empty.')}${level.more ? note('Only the first 2,000 entries are shown. Collect the entire folder to take all of them.') : ''}`;
            }
            drawConfirm();
        }
        let wait = 0;
        async function samples(q) {
            let answer;
            try { const r = await fetch(`/api/malware-db/samples?${new URLSearchParams({ q, limit: 100 })}`, { credentials: 'same-origin' }); if (!r.ok) throw new Error(); answer = await r.json(); } catch { answer = null; }
            const out = modal.isConnected && form.source === 'malware_repository' && at('[data-found]');
            if (!out) return;
            const list = answer?.samples || answer?.items || [];
            list.forEach(s => form.sizes.set(s.sha256, s.file_size || 0));
            out.innerHTML = !answer ? notice('error', 'Samples could not be loaded.', 'Try again.') : list.length ? picks(list.map(s => pick(s.sha256, s.original_filename, s.file_size, `<small>${esc(s.sha256.slice(0, 16))}…</small>`)).join('')) : note('No sample matches.');
        }
        function drawMode() {
            if (!modes().includes(form.mode)) form.mode = modes()[0];
            at('[data-mode]').innerHTML = manifest || modes().length < 2 ? '' : `<div class="ev-modes" role="group" aria-label="Collection mode">${modes().map(m => `<button type="button" data-ev-mode="${m}" aria-pressed="${m === form.mode}"><strong>${esc(MODE_TEXT[m][0])}</strong><small>${esc(form.source === 'upload' && m === 'metadata' ? 'Names and sizes without storing content' : MODE_TEXT[m][1])}</small></button>`).join('')}</div>`;
        }
        function drawSources() {
            if (manifest) return;
            get('source').innerHTML = `${state.sources.items.length ? `<optgroup label="Approved folders">${state.sources.items.map(s => `<option value="${esc(s.id)}"${s.available ? '' : ' disabled'}>${esc(s.name)}${s.available ? '' : ' (not available)'}</option>`).join('')}</optgroup>` : ''}<option value="upload">Upload from this computer</option><option value="malware_repository">Malware Repository</option>`;
            get('source').value = form.source;
        }
        const change = more => { Object.assign(form, { path: '', files: [], sizes: new Map(), chosen: new Set() }, more); drawMode(); drawScope(); };
        drawSources(); drawMode(); drawScope();
        modal.addEventListener('click', event => {
            const el = event.target.closest('[data-ev-mode],[data-go],[data-all],[data-choose],[data-approve]');
            if (!el) return;
            const d = el.dataset;
            if (d.evMode) { if (d.evMode !== form.mode) { change({ mode: d.evMode }); at(`[data-ev-mode="${d.evMode}"]`)?.focus(); } }
            else if ('go' in d) { form.path = d.go; drawScope(); }
            else if ('all' in d) { const all = [...modal.querySelectorAll('[data-pick]')], on = all.some(i => !i.checked); all.forEach(i => { i.checked = on; form.chosen[on ? 'add' : 'delete'](i.value); }); drawConfirm(); }
            else if (d.choose) at(`[data-input="${d.choose}"]`).click();
            else if ('approve' in d) approveDialog(id => newDialog({ source: id }));
        });
        modal.addEventListener('change', event => {
            const el = event.target;
            if (el.name === 'source') change({ source: el.value });
            else if ('pick' in el.dataset) { form.chosen[el.checked ? 'add' : 'delete'](el.value); drawConfirm(); }
            else if (el.dataset.input) { form.files = [...el.files]; drawScope(); }
        });
        modal.addEventListener('input', event => { if ('samples' in event.target.dataset) { clearTimeout(wait); wait = setTimeout(() => samples(event.target.value.trim()), 250); } });
        at('[data-start]').addEventListener('click', event => submit(modal, event.currentTarget, async () => {
            const upload = form.source === 'upload';
            if (upload && !form.files.length) throw new Error('Choose the files or the folder first.');
            if (!upload && form.mode === 'selected' && !form.chosen.size) throw new Error('Select at least one file.');
            if (!get('approve').checked) throw new Error('Confirm the source and the scope.');
            const size = name => { const value = Number(get(name).value); if (!(value > 0)) throw new Error('Enter limits above zero in Advanced Settings.'); return value; };
            const started = await api('/collections', 'POST', { name: get('name').value.trim(), source_id: form.source, mode: form.mode, case_id: picker.value?.id ?? null, approve: true,
                settings: { max_total: Math.round(size('max_total') * MB), max_file: Math.round(size('max_file') * MB), max_files: Math.round(size('max_files')), skip_duplicates: get('skip_duplicates').checked, keep_structure: get('keep_structure').checked, sha256: get('sha256').checked, triage: get('triage').checked },
                scope: upload ? { files: form.files.map(f => ({ path: pathOf(f), size: f.size, modified: new Date(f.lastModified || 0).toISOString() })) } : { folder: form.mode === 'selected' ? '' : form.path, paths: form.mode === 'selected' ? [...form.chosen] : [] } });
            modal.mantisClose(true);
            if (upload && started.status === 'receiving') { uploads.set(started.id, { files: new Map(form.files.map(f => [pathOf(f).split('/').filter(p => p && p !== '.').join('/'), f])) }); send(started.id, started.upload); }
            toast(started.status === 'completed' ? 'Collection completed.' : 'Collection started. You can keep working in MANTIS.');
            openOne(started.id);
        }));
    }

    // ---- Actions ----
    const fileOf = id => state.open?.files.find(f => f.id === Number(id));
    const act = async (work, text) => { try { const answer = await work(); if (text) toast(text); return answer; } catch (problem) { if (problem.message !== 'signed out') window.mantisAlert({ title: 'Not possible', message: problem.message }); return null; } };
    const caseOf = async (c, file) => window.CaseTools.addToCase({ open: 'evidence', items: [{ part: 'items', label: file ? flat(file.name) : c.name, detail: file ? file.sha256 || '' : `${plural(c.counts.total, 'file')}, ${formatBytes(c.counts.bytes)}`, data: {} }],
        notice: c.restricted ? 'The source is restricted. The case gets only the ID and the status of the collection.' : `The case gets a reference with ${file ? 'path, size and hashes' : 'source, numbers and status'}. Everybody who reads the case sees them. The files stay in your collection.`,
        send: ({ items, ...body }) => api(`/collections/${c.id}/case`, 'PUT', { ...body, ...(file ? { file_ids: [file.id] } : {}) }), onDone: () => reload(true) });
    function goLab(id) {
        document.querySelector('[data-tab="binary-lab"]')?.click();
        window.BinaryLab.useHostPath(`evidence:${id}`);
        toast('The file is selected in Malware Analysis. Check the options, then start the analysis there.');
    }
    async function classDialog(file) {
        const modal = dialog({ title: 'Change Class', body: `${error}${field('Class of this file', `<select class="hd-input" autofocus>${Object.entries(CLASSES).map(([k, l]) => `<option value="${k}"${k === file.classification ? ' selected' : ''}>${l}</option>`).join('')}</select>`)}${note('Your assessment. MANTIS does not classify files on its own.')}`, footer: formButton('Save', '', 'data-save', 'primary') });
        modal.querySelector('[data-save]').addEventListener('click', event => submit(modal, event.currentTarget, async () => { await api(`/files/${file.id}`, 'PATCH', { classification: modal.querySelector('select').value }); modal.mantisClose(true); toast('Class saved.'); reload(true); }));
    }
    const download = url => { const link = Object.assign(document.createElement('a'), { href: url, download: '' }); document.body.append(link); link.click(); link.remove(); };
    const actions = {
        new: () => newDialog(), collect: ({ id }) => newDialog({ source: id }), approve: () => approveDialog(), open: ({ id }) => openOne(id), retry: () => reload(),
        back: () => { state.open = null; home(); },
        expand: ({ path }) => { if (!state.expanded.delete(path)) state.expanded.add(path); render(); box.querySelector(`[data-ev="expand"][data-path="${CSS.escape(path)}"]`)?.focus({ preventScroll: true }); },
        folder: ({ path }) => { state.folder = path; if (path) state.expanded.add(path); render(); box.querySelector(`[data-ev="folder"][data-path="${CSS.escape(path)}"]`)?.focus({ preventScroll: true }); },
        revoke: async ({ id, name }) => { if (!await window.mantisConfirm({ title: 'End Approval', message: `MANTIS will no longer collect from "${name}". Collected files stay.`, confirmText: 'End Approval', danger: true })) return; await act(() => api(`/sources/${id}`, 'DELETE'), 'Approval ended.'); home(true); },
        pause: async ({ id }) => { const job = uploads.get(id); if (job) job.stop = true; await act(() => api(`/collections/${id}/pause`, 'POST')); reload(true); },
        cancel: async ({ id }) => { if (!await window.mantisConfirm({ title: 'Cancel Collection', message: 'The remaining files are not collected. Files that were already collected stay in the collection.', confirmText: 'Cancel Collection', cancelText: 'Keep Collecting', danger: true })) return; const job = uploads.get(id); if (job) job.stop = true; await act(() => api(`/collections/${id}/cancel`, 'POST'), 'Collection cancelled.'); uploads.delete(id); reload(true); },
        finish: async ({ id }) => { await act(() => api(`/collections/${id}/finish`, 'POST')); uploads.delete(id); reload(true); },
        resume: async ({ id }) => {
            if (state.open.source.kind !== 'upload') { await act(() => api(`/collections/${id}/resume`, 'POST')); return reload(true); }
            const go = async files => { const answer = await act(() => api(`/collections/${id}/resume`, 'POST')); if (!answer) return; uploads.set(id, { files }); send(id, answer.upload); reload(true); };
            if (uploads.get(id)) return go(uploads.get(id).files);
            // The browser does not keep access to files, so they are chosen again. Path and size must be the same.
            const nested = state.open.files.some(f => f.path.includes('/')), input = Object.assign(document.createElement('input'), { type: 'file', multiple: true, webkitdirectory: nested });
            toast(nested ? 'Choose the same folder again.' : 'Choose the same files again.');
            input.addEventListener('change', () => go(new Map([...input.files].map(f => [pathOf(f), f]))));
            input.click();
        },
        delete: async ({ id }) => {
            const c = state.open?.id === id ? state.open : state.history?.find(x => x.id === id);
            if (!await window.mantisConfirm({ title: 'Delete Collection', message: `This deletes the record of "${c.name}" and its stored files. Files that another collection uses stay. The original files at the source are not touched.`, details: `${plural(c.counts.total, 'file')}, ${formatBytes(c.counts.bytes)}`, confirmText: 'Delete Collection', danger: true, icon: 'delete' })) return;
            const answer = await act(() => api(`/collections/${id}`, 'DELETE'));
            if (!answer) return;
            toast(`Collection deleted. ${plural(answer.files_removed, 'stored file')} removed${answer.files_kept ? `, ${answer.files_kept} kept for other collections` : ''}.`);
            state.open = null; home(true);
        },
        manifest: ({ id }) => download(`/api/opendir/evidence/collections/${id}/manifest`), contents: () => newDialog({ source: state.open.source.id, mode: 'selected', manifest: state.open }),
        verify: async ({ id }) => {
            const out = document.getElementById('ev-verify-result');
            if (out) out.innerHTML = note('Verifying SHA-256 integrity of stored objects…');
            try {
                const res = await api(`/collections/${id}/verify`, 'POST');
                const ok = res.missing === 0 && res.mismatch === 0;
                if (out) out.innerHTML = notice(ok ? 'check' : 'warning', 'Integrity verification:', `${res.verified} verified, ${res.missing} missing, ${res.mismatch} mismatched out of ${res.total_stored} stored file(s) (${O.time(res.checked_at)}).`, ok ? '' : 'is-loud')
                    + ((res.issues || []).length ? `<ul class="infra-list">${res.issues.map(i => `<li>${badge('high', i.status === 'missing' ? 'Missing' : 'Changed')} <span class="hd-mono">${safe(i.path)}</span></li>`).join('')}${res.missing + res.mismatch > res.issues.length ? `<li>${(res.missing + res.mismatch - res.issues.length).toLocaleString()} more are not listed.</li>` : ''}</ul>` : '');
            } catch (err) {
                if (out) out.innerHTML = notice('error', 'Integrity check failed:', err.message, 'is-loud');
            }
        },
        'global-search': async () => {
            const out = document.getElementById('ev-global-results');
            if (!out) return;
            const p = new URLSearchParams();
            const q = (document.getElementById('ev-global-q')?.value || '').trim();
            const mn = (document.getElementById('ev-global-min')?.value || '').trim();
            const mx = (document.getElementById('ev-global-max')?.value || '').trim();
            const df = (document.getElementById('ev-global-from')?.value || '').trim();
            const dt = (document.getElementById('ev-global-to')?.value || '').trim();
            if (q) p.set('q', q);
            if (mn) p.set('min_bytes', mn);
            if (mx) p.set('max_bytes', mx);
            if (df) p.set('date_from', df);
            if (dt) p.set('date_to', dt);
            out.innerHTML = note('Searching your collections…');
            try {
                const res = await api('/files/search?' + p.toString());
                const items = res.items || [];
                if (!items.length) { out.innerHTML = note('No matching files found in your collections.'); return; }
                out.innerHTML = `<div class="hd-table-wrap"><table class="hd-table"><thead><tr><th>File</th><th>Collection</th><th>Size</th><th>SHA-256</th><th>Type</th></tr></thead><tbody>${items.map(f => `<tr>
                    <td>${safe(f.name)}<small style="display:block;">${safe(f.path)}</small></td>
                    <td><button type="button" class="ti-linkbtn" data-ev="open" data-id="${esc(f.collection_id)}">${safe(f.collection_name)}</button></td>
                    <td>${f.size == null ? muted('Unknown') : esc(formatBytes(f.size))}</td>
                    <td class="hd-mono">${f.sha256 ? esc(f.sha256.slice(0, 16)) + '…' : muted(f.restricted ? 'Restricted' : 'None')}</td>
                    <td>${esc(f.file_type || 'Unknown')}</td>
                </tr>`).join('')}</tbody></table></div>`;
            } catch (err) {
                out.innerHTML = notice('error', 'Search failed:', err.message, 'is-loud');
            }
        },
        case: () => caseOf(state.open), 'case-file': ({ id }) => caseOf(state.open, fileOf(id)), 'case-open': ({ id }) => window.tiCases.openCase(Number(id), 'evidence'),
        triage: ({ id }) => window.StaticTriage.open(`/api/opendir/evidence/files/${id}/triage`, flat(fileOf(id).name)), lab: ({ id }) => goLab(Number(id)), classify: ({ id }) => classDialog(fileOf(id)),
        lookup: ({ id }) => { const input = document.getElementById('ioc-input'), { sha256 } = fileOf(id); document.querySelector('.nav-item[data-tab="ioc-search"]')?.click(); input.value = sha256; input.dispatchEvent(new Event('input', { bubbles: true })); input.focus(); toast('The hash is entered. Choose your sources, then start the search.'); },
        download: ({ id }) => { download(`/api/opendir/evidence/files/${id}/download`); toast('Downloading the protected ZIP. Password: infected'); },
        repository: async ({ id }) => {
            const file = fileOf(id);
            if (!await window.mantisConfirm({ title: 'Add to Malware Repository', message: `${state.sources?.shared ? 'Every analyst of this server can see samples of the repository. ' : ''}The sample gets the note "${file.classification === 'malware' ? 'confirmed malware' : 'unconfirmed'}" and its origin.`, details: flat(file.name), confirmText: 'Add Sample' })) return;
            const answer = await act(() => api(`/files/${id}/repository`, 'POST'));
            if (answer) toast(answer.duplicate ? 'The repository already has this content.' : 'Added to the Malware Repository.');
        },
    };

    window.OpenDirEvidence = {
        mount(element) {
            box = element;
            element.addEventListener('click', event => { const el = event.target.closest('[data-ev]'); if (el && !el.disabled) actions[el.dataset.ev]?.(el.dataset); });
            const known = state.open ? Boolean(state.open.files) : Boolean(state.history);
            if (known) render();
            reload(known);
        },
        start: () => newDialog(),
        leave: () => { state.open = null; },
        /** Saves the names of a directory that OpenDir Hunt already read. Contacts nobody. */
        async listing(id) { const made = await act(() => api('/collections', 'POST', { source_id: 'opendir', mode: 'metadata', scope: { directory_id: id }, approve: true }), 'The listing is saved as evidence, without file contents.'); if (made) { state.open = { id: made.id }; state.history = null; state.loading = true; } return Boolean(made); },
    };
    document.addEventListener('mantis:user-changed', () => {
        turn += 1; asked += 1; clearTimeout(timer);
        for (const job of uploads.values()) job.stop = true;
        uploads.clear();
        document.querySelector('.ev-modal')?.mantisClose(true);
        state = fresh();
        if (box) box.innerHTML = '';
    });
})();

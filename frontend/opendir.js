/**
 * OpenDir Hunt: Directories, Artifacts, Hunt History and Bookmarks. Talks only to /api/opendir/*.
 * It shows the contract opendir-2 (docs/planning/opendir-hunt-revamp/RESULT-CONTRACT.md).
 * Only a new hunt can ask a provider. Tabs, filters, pages, details, comparisons and earlier hunts read saved records.
 * Addresses can belong to hostile servers, so they are shown and copied defanged and are never links.
 * Names in listings are written by strangers: all of them are escaped, and the page stays out of AI requests.
 */
(() => {
    'use strict';
    const M = window.MantisUtils, O = window.IocObservations, { rows, table, copyBtn } = window.IocVirusTotal.ui;
    const { escapeHtml: esc, icon, badge, stateHtml, menuHtml, openModal, safeUrl, formatBytes, defangIoc } = M;
    const TABS = { directories: 'Directories', artifacts: 'Artifacts', hunts: 'Hunt History', bookmarks: 'Bookmarks', evidence: 'Evidence Collection' };
    const LOAD = 500, FILES = 1000;
    const fresh = () => ({ tab: 'directories', part: 'brief', lists: {}, files: null, fileScope: 'threat', hunts: null, marks: null, status: null, detail: null, hunt: null, compared: null, back: null });
    let state = fresh(), turn = 0, timer = 0, asked = 0;

    const pane = () => document.getElementById('opendir-pane');
    const visible = () => { const p = pane(); return p && p.style.display !== 'none'; };
    const plural = (n, one, many = `${one}s`) => `${Number(n).toLocaleString()} ${Number(n) === 1 ? one : many}`;
    const words = value => String(value ?? '').replaceAll('_', ' ');
    const sentence = value => { const text = words(value); return text.charAt(0).toUpperCase() + text.slice(1); };
    const muted = text => `<span class="vtr-muted">${esc(text)}</span>`;
    const note = text => `<p class="vtr-note">${esc(text)}</p>`;
    const when = value => value ? `<span title="${esc(value)}">${esc(O.time(value))}</span>` : '';
    const compare = (a, b) => String(a ?? '').localeCompare(String(b ?? ''), undefined, { numeric: true });
    const button = (act, label, symbol, more = '') => `<button type="button" class="sigma-btn-secondary hd-small" data-od="${act}" ${more}>${symbol ? icon(symbol) : ''} ${esc(label)}</button>`;
    const act = (name, label, symbol, more = '') => `<button type="button" class="sgm-icon-btn" data-od="${name}" ${more} title="${esc(label)}" aria-label="${esc(label)}">${icon(symbol)}</button>`;
    const head = (title, text, extra = '') => `<div class="infra-head"><div><h4>${esc(title)}</h4>${text ? note(text) : ''}</div>${extra}</div>`;
    const notice = (symbol, title, text, tone = '') => `<div class="infra-notice ${tone}">${icon(symbol)}<p><strong>${esc(title)}</strong> ${esc(text)}</p></div>`;
    const empty = (kind, title, text, extra) => `<div class="infra-empty">${stateHtml(kind, title, text, extra)}</div>`;
    const list = values => `<ul class="infra-list">${values.map(v => `<li>${v}</li>`).join('')}</ul>`;

    async function api(path, method = 'GET', body) {
        const mine = turn;
        let response;
        try {
            response = await fetch(`/api/opendir${path}`, { method, credentials: 'same-origin', ...(body === undefined ? {} : { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }) });
        } catch { throw new Error('MANTIS could not be reached. Check that it is running, then try again.'); }
        const data = await response.json().catch(() => ({}));
        if (mine !== turn) throw new Error('signed out');
        if (response.ok) return data;
        const detail = data.detail;
        throw new Error(typeof detail === 'string' ? detail : Array.isArray(detail) ? detail.map(d => d.msg).join(' ') : `The request failed (HTTP ${response.status}).`);
    }

    // ---- Labels ----
    const SCOPE_TONE = { threat: 'high', association: 'medium', review: 'neutral', excluded: 'neutral' };
    const STATUS_TONE = { confirmed: 'valid', reported: 'low', not_a_listing: 'neutral', not_reachable: 'medium', check_failed: 'medium' };
    const CLASSES = { provider_reported: 'Reported by a provider', observed_metadata: 'Read from the listing', local_intelligence: 'Local intelligence', unverified_association: 'Only the name is equal', analyst_assessment: 'Analyst', unknown: 'Unknown' };
    const KINDS = { campaign: 'Incident', toolkit: 'Tool', threat_actor: 'Threat actor', research: 'Report', cve: 'Vulnerability', malware: 'Malware or tool', provider_report: 'Provider label' };
    const FOUND = { listed: ['Listed', 'valid'], no_longer_listed: ['No longer listed', 'neutral'], unknown: ['Unknown since the last check', 'medium'] };
    const HUNT = { queued: ['Waiting', 'neutral'], running: ['Running', 'low'], completed: ['Completed', 'valid'], failed: ['Failed', 'critical'], cancelled: ['Cancelled', 'neutral'], interrupted: ['Interrupted', 'medium'] };
    const MODES = { keyword: 'Name on a listing page', global: 'Listing patterns', targeted: 'Direct check' };
    const own = (map, key, other) => Object.hasOwn(map, key) ? map[key] : other;
    const running = job => ['queued', 'running'].includes(job?.status);
    const lastSeen = d => d.history.last_observed || d.history.provider_reports.map(r => r.observed_at).filter(Boolean).sort().at(-1) || '';
    const filesCell = d => ({ available: plural(d.artifacts.files, 'file'), partial: `${plural(d.artifacts.files, 'file')}, not complete`, earlier: `${plural(d.artifacts.files, 'file')}, earlier check`, empty: 'Empty listing' }[d.artifacts.state] || null);
    const address = d => `<div class="infra-value"><button type="button" class="ti-linkbtn hd-mono od-address" data-od="open" data-id="${esc(d.id ?? '')}"${d.id == null ? ' disabled title="Not saved, so it has no record to open"' : ''}>${esc(d.identity.defanged)}</button>${copyBtn(d.identity.defanged, 'defanged address')}</div>`;
    const why = d => d.relevance.basis.length ? `${d.relevance.basis.slice(0, 2).map(b => `<div>${esc(b.text)}</div>`).join('')}<small>${esc(own(CLASSES, d.relevance.basis[0].evidence_class, 'Unknown'))}${d.relevance.basis_total > 2 ? `, ${d.relevance.basis_total - 2} more` : ''}</small>` : muted(d.role.label);

    // ---- Directory lists ----
    const DIRECTORY = {
        many: 'directories', always: true, heads: ['Directory', 'Why it is here', 'Status', 'Artifacts', 'Last observed', 'Actions'],
        text: d => [d.identity.defanged, d.identity.url, d.identity.title, d.identity.ip, d.role.label, d.bookmark?.notes, d.review.note, ...d.relevance.basis.map(b => b.text)].join(' '),
        filters: [{ key: 'role', label: 'Roles', of: d => [d.role.label] }, { key: 'status', label: 'States', of: d => [d.verification.label] }, { key: 'review', label: 'Reviews', of: d => [d.review.label] }],
        sort: { seen: ['Last observed', (a, b) => compare(lastSeen(b), lastSeen(a))], host: ['Address', (a, b) => compare(a.identity.host, b.identity.host)], files: ['Number of files', (a, b) => b.artifacts.files - a.artifacts.files] },
        date: d => lastSeen(d).slice(0, 10),
        row: (d, toggle) => `<tr><td class="infra-kind"><div class="od-first">${toggle}${address(d)}</div>${d.identity.title ? `<small>${esc(d.identity.title)}</small>` : ''}</td><td>${why(d)}</td>
            <td>${badge(own(STATUS_TONE, d.verification.status, 'neutral'), d.verification.label, d.verification.statement)}${d.review.value ? `<small>${esc(d.review.label)}</small>` : ''}</td><td>${esc(filesCell(d) || '') || muted('Not read')}</td><td>${when(lastSeen(d)) || muted('Unknown')}</td>
            <td>${d.id == null ? muted('Not saved') : `<div class="sgm-row-actions">${act('open', 'Open directory', 'visibility', `data-id="${d.id}"`)}${act('mark', d.bookmark ? 'Edit bookmark' : 'Bookmark', d.bookmark ? 'star' : 'star_border', `data-id="${d.id}"`)}</div>`}</td></tr>`,
        detail: d => `<div class="infra-detail">${note(d.relevance.statement)}${d.relevance.basis.length ? list(d.relevance.basis.map(b => `<strong>${esc(b.text)}.</strong> ${esc(b.statement)}`)) : ''}${rows([['Role', d.role.label], ['Role, basis', d.role.statement], ['Bookmark note', d.bookmark?.notes], ['Review note', d.review.note]])}</div>`,
    };
    /** Records that a source closes are only counted, never listed as rows. */
    const directories = (id, items, extra) => { const open = items.filter(d => !d.restricted), closed = items.length - open.length; return `${open.length ? O.grid(id, open, { ...DIRECTORY, ...extra }) : ''}${closed ? note(`${plural(closed, 'record is', 'records are')} not shown, because the terms of the source do not clearly allow saving them.`) : ''}`; };

    function metrics(summary) {
        const fact = (label, value, title) => `<div title="${esc(title)}"><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`;
        return `<dl class="od-metrics">${fact('Threat-related directories', summary.scopes.threat.toLocaleString(), 'Threat intelligence or a provider reports malicious activity for the address')}${fact('Listing confirmed', summary.confirmed.toLocaleString(), 'MANTIS read the listing of these threat-related directories')}
            ${fact('Listed artifacts', summary.artifacts.toLocaleString(), 'Files in the listings of threat-related directories')}${fact('Reviewed', summary.reviewed.toLocaleString(), 'Threat-related directories with an assessment of an analyst')}${fact('Unverified associations', summary.scopes.association.toLocaleString(), 'Not part of the numbers before')}</dl>`;
    }
    function group(scope, title, text, count) {
        const loaded = state.lists[scope];
        return `<details class="od-group" data-od-group="${scope}"${loaded?.open ? ' open' : ''}><summary><strong>${esc(title)}</strong> <span>${count.toLocaleString()}</span></summary><div class="infra-pane">${note(text)}${!loaded?.data ? stateHtml('loading', 'Loading directories') : directories(`od-${scope}`, loaded.data.items)}</div></details>`;
    }
    function directoriesTab() {
        const data = state.lists.threat?.data;
        if (!data) return stateHtml('loading', 'Loading directories');
        const { scopes } = data.summary, rest = scopes.association + scopes.review + scopes.excluded;
        return `${metrics(data.summary)}${data.scan_limited ? notice('info', 'Not everything is counted.', `Lists and numbers cover the ${data.scan_limit.toLocaleString()} newest directories.`) : ''}
            <section>${head('Threat-related directories', 'Documented by threat intelligence or reported by a provider as malicious. MANTIS did not verify these reports independently.')}
            ${data.items.length ? directories('od-threat', data.items) : empty('empty', 'No threat-related directories', rest ? `No source documents a threat for the ${plural(rest, 'saved directory', 'saved directories')}. They are in the groups below.` : 'A hunt asks the search indexes that you select. MANTIS then compares each address with its local threat intelligence.', button('new', 'New Hunt', 'add'))}
            ${data.total > data.items.length ? note(`The newest ${data.items.length} of ${data.total.toLocaleString()} are loaded.`) : ''}</section>
            ${scopes.association ? group('association', 'Unverified associations', 'A name, a tool with many legitimate users, an older record or a mark of an analyst. None of these documents a threat at this address.', scopes.association) : ''}
            ${scopes.review ? group('review', 'Review area: not classified', 'No source connects these records with a threat. File names, types and exposed private files alone do not make a directory threat-related.', scopes.review) : ''}
            ${scopes.excluded ? group('excluded', 'Review area: excluded', 'Software mirrors, public repositories and directories that an analyst marked as false positive. The records are kept.', scopes.excluded) : ''}
            ${scopes.restricted ? note(`${plural(scopes.restricted, 'record is', 'records are')} in no group, because the terms of the source do not clearly allow saving them.`) : ''}`;
    }

    // ---- Artifacts ----
    const reported = f => f.reported_hash ? `<code>${esc(`${f.reported_hash.type} ${f.reported_hash.value}`)}</code><small>${esc(f.reported_hash.source || 'Unknown source')}</small>` : muted('None reported');
    const ARTIFACT = {
        many: 'artifacts', always: true, date: f => String(f.last_recorded || '').slice(0, 10),
        text: f => [f.name, f.category_label, f.hash_in_name?.value, f.directory?.defanged].join(' '),
        sort: { seen: ['Last observed', (a, b) => compare(b.last_recorded, a.last_recorded) || compare(a.name, b.name)], name: ['Name', (a, b) => compare(a.name, b.name)], size: ['Size', (a, b) => (b.size ?? -1) - (a.size ?? -1)], listed: ['Listed date', (a, b) => compare(b.listed_modified, a.listed_modified)] },
        detail: f => `<div class="infra-detail">${rows([['Type', f.category === 'unknown' ? 'Unknown' : `${f.category_label}, from the ${f.category_basis}`], ['Reported hash', { html: reported(f) }], ['Hash in the name', f.hash_in_name ? `${f.hash_in_name.type.toUpperCase()} ${f.hash_in_name.value}. ${f.hash_in_name.status}` : ''], ['Listed date', f.listed_modified ? `${f.listed_modified.replace('T', ' ')}. ${f.listed_modified_note}` : 'Not stated'],
            ['First observed', O.time(f.first_recorded)], ['Last observed', O.time(f.last_recorded)], ['No longer listed since', O.time(f.no_longer_listed_since)], ['Sources', f.sources?.map(s => `${s.label} (${s.about})`).join(', ')], ['Handling', 'Metadata only. MANTIS did not read, download or run this file.'], ['Private data', f.sensitive?.reason]])}</div>`,
    };
    const artifactRow = place => (f, toggle) => { const [label, tone] = own(FOUND, f.verification, ['Unknown', 'neutral']); return `<tr><td class="infra-kind"><div class="od-first">${toggle}<div><code>${esc(f.name)}</code>${f.sensitive ? `<small>${esc(f.sensitive.reason)}</small>` : ''}</div></div></td><td>${esc(f.category_label)}</td><td>${f.size == null ? muted('Not stated') : esc(formatBytes(f.size))}</td><td>${reported(f)}</td><td>${badge(tone, label)}</td><td>${when(f.last_recorded)}</td>
        ${place ? `<td><button type="button" class="ti-linkbtn hd-mono od-address" data-od="open" data-id="${f.directory.id}">${esc(f.directory.defanged)}</button><small>${esc(f.directory.scope_label)}</small></td>` : `<td>${act('case', 'Add to case', 'work_outline', `data-kind="artifact" data-key="${esc(f.id)}" data-label="${esc(f.name)}"`)}</td>`}</tr>`; };
    const ARTIFACT_HEADS = ['Name', 'Type', 'Size', 'Reported hash', 'State', 'Last observed'];
    const artifactFilters = [{ key: 'category', label: 'Types', of: f => [f.category_label] }, { key: 'state', label: 'States', of: f => [own(FOUND, f.verification, ['Unknown'])[0]] }];
    function artifactsTab() {
        const data = state.files, names = { threat: 'Threat-related', association: 'Unverified associations', review: 'Not classified', excluded: 'Excluded' };
        const pick = `<label class="od-pick">Directories <select class="sigma-filter-select" data-od-field="fileScope">${Object.entries(names).map(([k, l]) => `<option value="${k}"${k === state.fileScope ? ' selected' : ''}>${l}</option>`).join('')}</select></label>`;
        if (!data) return `<section>${head('Artifacts', '', pick)}${stateHtml('loading', 'Loading artifacts')}</section>`;
        const a = data.availability, parts = [[a.available, 'with a complete listing'], [a.partial, 'with an incomplete listing'], [a.earlier, 'with files from an earlier check only'], [a.empty, 'with an empty listing'], [a.unavailable, 'without any listing, so the files are unknown']].filter(p => p[0]);
        const cover = a.directories ? notice(a.unavailable || a.partial || a.earlier ? 'info' : 'check_circle', `${plural(a.directories, 'directory', 'directories')}:`, `${parts.map(([n, text]) => `${n.toLocaleString()} ${text}`).join(', ')}. ${a.unavailable ? a.note : ''}`) : '';
        return `<section>${head('Artifacts', 'Names and metadata that a listing shows. A name does not show what a file does.', pick)}${cover}
            ${data.items.length ? O.grid(`od-files-${state.fileScope}`, data.items, { ...ARTIFACT, heads: [...ARTIFACT_HEADS, 'Directory'], row: artifactRow(true), filters: [...artifactFilters, { key: 'source', label: 'Sources', of: f => f.sources.map(s => s.label) }] })
                : !a.directories ? empty('empty', 'No directories in this group', 'Artifacts appear when a directory of this group has a listing.') : a.unavailable + a.earlier === a.directories ? empty('empty', 'The files are unknown', 'No listing of these directories was read. This is not the same as an empty directory.') : empty('empty', 'No files were listed', 'The listings that were read contain no files.')}
            ${data.total > data.items.length ? note(`${data.items.length.toLocaleString()} of ${data.total.toLocaleString()} artifacts are loaded, the newest first.`) : ''}</section>`;
    }

    // ---- Hunts ----
    const query = j => j.mode === 'targeted' ? defangIoc(j.query) : j.query || 'Built-in listing patterns';
    const SOURCES = { fofa: 'FOFA', zoomeye: 'ZoomEye', offensive_ai_intel: 'AOF Intelligence', c2_exposure: 'C2 & Tool Exposure', cti_articles: 'CTI Articles', vulnerability_intel: 'Vulnerability Intel', malware_tools_knowledge: 'Malware & Tools KB', c2_hunting_catalog: 'C2 Hunting Catalog', user: 'Direct check' };
    const provider = name => own(SOURCES, name, sentence(name));
    const saidOf = j => { const n = j.counters.reported; return j.mode === 'targeted' ? (j.counters.verified ? 'Listing confirmed' : running(j) ? '' : 'No listing confirmed') : typeof n === 'number' ? `${plural(n, 'address', 'addresses')} reported` : ''; };
    const requests = j => { const n = j.mode === 'targeted' ? j.counters.contacts : j.counters.requests; return n === null ? 'Not measured' : typeof n === 'number' ? n.toLocaleString() : 'Not recorded'; };
    const HUNTS = {
        many: 'hunts', always: true, heads: ['Hunt', 'Result', 'Saved records', 'Requests', 'Status', 'Started', 'Actions'], text: j => [j.query, query(j), MODES[j.mode], ...j.providers.map(provider)].join(' '),
        filters: [{ key: 'found', label: 'Hunts', of: j => [j.scopes.threat ? 'With threat-related records' : 'Without threat-related records'] }, { key: 'mode', label: 'Kinds', of: j => [own(MODES, j.mode, j.mode)] }, { key: 'status', label: 'States', of: j => [own(HUNT, j.status, [j.status])[0]] }],
        sort: { newest: ['Newest', (a, b) => compare(b.created_at, a.created_at)], threats: ['Threat-related records', (a, b) => b.scopes.threat - a.scopes.threat] }, date: j => j.created_at.slice(0, 10),
        row: j => { const [label, tone] = own(HUNT, j.status, [j.status, 'neutral']); return `<tr><td class="infra-kind"><button type="button" class="ti-linkbtn hd-mono od-address" data-od="hunt" data-id="${esc(j.id)}">${esc(query(j))}</button><small>${esc(own(MODES, j.mode, j.mode))}${j.providers.length ? `: ${esc(j.providers.map(provider).join(', '))}` : ''}</small></td><td>${esc(saidOf(j)) || muted('Not recorded')}</td>
            <td>${j.saved ? `${plural(j.scopes.threat, 'threat-related', 'threat-related')}<small>${esc([[j.scopes.association, 'unverified'], [j.scopes.review + j.scopes.excluded, 'in the review area'], [j.scopes.restricted, 'not shown']].filter(p => p[0]).map(p => p.join(' ')).join(', '))}</small>` : muted('None')}</td><td>${esc(requests(j))}</td><td>${badge(tone, label)}</td><td>${when(j.created_at)}</td>
            <td><div class="sgm-row-actions">${act('hunt', 'Open hunt', 'visibility', `data-id="${esc(j.id)}"`)}${running(j) ? act('cancel', 'Cancel hunt', 'cancel', `data-id="${esc(j.id)}"`) : ''}</div></td></tr>`; },
    };
    function huntsTab() {
        const data = state.hunts;
        if (!data) return stateHtml('loading', 'Loading hunts');
        return `<section>${head('Hunt history', 'Opening a hunt shows what MANTIS saved. It asks no provider.')}${data.items.length ? O.grid('od-hunts', data.items, HUNTS) : empty('empty', 'No hunts yet', 'Every hunt appears here, also one without findings.', button('new', 'New Hunt', 'add'))}
            ${data.total > data.items.length ? note(`The newest ${data.items.length} of ${data.total.toLocaleString()} hunts are loaded.`) : ''}</section>`;
    }
    const COVER = { reported: ['Answered', 'valid'], partial: ['Answered in part', 'medium'], no_records: ['No records', 'neutral'], failed: ['Failed', 'critical'], cancelled: ['Not asked', 'neutral'] };
    function huntPage() {
        const { job, results, groups } = state.hunt, [label, tone] = own(HUNT, job.status, [job.status, 'neutral']), scopes = results?.scopes;
        const part = (scope, title) => !scopes?.[scope] ? '' : `<details class="od-group" data-od-found="${scope}"${groups[scope] ? ' open' : ''}><summary><strong>${title}</strong> <span>${scopes[scope].toLocaleString()}</span></summary><div class="infra-pane">${groups[scope] ? directories(`od-hunt-${scope}`, groups[scope].items) : stateHtml('loading', 'Loading directories')}</div></details>`;
        return `<div>${button('back', 'Back', 'arrow_back')}</div>
            <div class="infra-seed"><div class="infra-seed-title"><code>${esc(query(job))}</code>${badge(tone, label)}${running(job) ? button('cancel', 'Cancel Hunt', 'cancel', `data-id="${esc(job.id)}"`) : ''}<span class="infra-at">Started ${when(job.created_at)}</span></div>
            ${rows([['Kind', own(MODES, job.mode, job.mode)], ['Result', saidOf(job)], ['Requests', requests(job)], ['Answers from the cache', job.counters.from_cache || ''], ['Refused addresses', job.counters.rejected || ''], ['Country', job.options.country]])}</div>
            ${job.error ? notice('error', 'The hunt did not finish.', job.error, 'is-warning') : ''}${running(job) ? notice('progress_activity', 'The hunt is running.', `${sentence(job.stage)}. This page updates itself.`) : ''}
            ${results ? `${notice(results.state === 'restored' ? 'history' : 'info', results.state === 'restored' ? 'Restored from saved records.' : 'Answers of this hunt.', results.note)}
            <section>${head('Threat-related directories')}${results.items.length ? directories('od-hunt-threat', results.items) : empty('empty', 'No threat-related directories in this hunt', scopes.association + scopes.review + scopes.excluded ? 'No source documents a threat for the addresses that were found. They are in the groups below.' : results.not_saved ? 'The reported addresses could not be saved.' : 'Nothing was found or saved.')}</section>
            ${part('association', 'Unverified associations')}${part('review', 'Review area: not classified')}${part('excluded', 'Review area: excluded')}` : ''}
            ${job.coverage.length ? `<section>${head('Providers')}${table(['Provider', 'State', 'Records', 'Requests', 'From the cache', 'Saved'], job.coverage.map(c => { const [text, color] = own(COVER, c.status, [c.status, 'neutral']); return `<tr><td>${esc(c.label)}</td><td>${badge(color, text)}${c.error ? `<small>${esc(c.error)}</small>` : ''}</td><td>${esc(c.records)}${c.available > c.records ? `<small>of ${c.available.toLocaleString()} at the provider</small>` : ''}</td><td>${c.requests === null ? muted('Not measured') : esc(c.requests)}</td><td>${esc(c.cached)}</td><td>${c.may_store ? 'Yes' : muted('No, the terms do not clearly allow it')}</td></tr>`; }).join(''))}</section>` : job.mode !== 'targeted' && !running(job) ? note('Which providers answered was not recorded for this older hunt.') : ''}
            <details class="od-group"><summary><strong>Events</strong> <span>${job.events.length}</span></summary><div class="infra-pane">${table(['Time', 'Event'], job.events.map(e => `<tr><td>${when(e.ts)}</td><td>${esc(e.message)}</td></tr>`).join(''))}</div></details>`;
    }

    function bookmarksTab() {
        const data = state.marks;
        if (!data) return stateHtml('loading', 'Loading bookmarks');
        const extra = { heads: ['Directory', 'Group', 'Note', 'Status', 'Bookmarked', 'Actions'], filters: [{ key: 'group', label: 'Groups', of: d => [d.relevance.label] }, ...DIRECTORY.filters], sort: { newest: ['Newest bookmark', (a, b) => compare(b.bookmark.created_at, a.bookmark.created_at)], host: DIRECTORY.sort.host }, date: undefined, many: 'bookmarks',
            row: (d, toggle) => `<tr><td class="infra-kind"><div class="od-first">${toggle}${address(d)}</div></td><td>${badge(own(SCOPE_TONE, d.relevance.value, 'neutral'), d.relevance.label, d.relevance.statement)}</td><td class="infra-note">${d.bookmark.notes ? esc(d.bookmark.notes) : muted('No note')}</td><td>${esc(d.verification.label)}<small>${esc(d.review.label)}</small></td><td>${when(d.bookmark.created_at)}</td>
                <td><div class="sgm-row-actions">${act('open', 'Open directory', 'visibility', `data-id="${d.id}"`)}${menuHtml(`<button type="button" data-od="mark" data-id="${d.id}">${icon('edit')} Edit Note</button><button type="button" class="danger" data-od="unmark" data-id="${d.id}">${icon('delete')} Remove Bookmark</button>`)}</div></td></tr>` };
        return `<section>${head('Bookmarks', 'Only you see your bookmarks and notes. MANTIS does not check bookmarked directories by itself.')}${data.items.length ? directories('od-marks', data.items, extra) : empty('empty', 'No bookmarks yet', 'Open a directory and select Bookmark to keep it here with a note.')}</section>`;
    }

    // ---- One directory ----
    const PARTS = { brief: 'Brief', artifacts: 'Artifacts', intelligence: 'Intelligence', timeline: 'Timeline', sources: 'Sources' };
    const ITEM = { fact: 'Observed', provider_claim: 'Reported', interpretation: 'Interpretation' };
    const briefPart = d => `${d.brief.sections.map(s => `<section>${head(s.title)}<ul class="infra-list od-brief">${s.items.map(i => `<li>${esc(i.text)}<small>${esc(own(ITEM, i.kind, ''))}${i.sources.filter(Boolean).length ? `: ${esc(i.sources.filter(Boolean).slice(0, 4).join(', '))}` : ''}</small></li>`).join('')}</ul></section>`).join('')}
        ${d.brief.questions.length ? `<section>${head('Open questions')}${list(d.brief.questions.map(esc))}</section>` : ''}<section>${head('Limitations')}${list(d.limitations.map(esc))}${note(`Method: ${d.brief.method}.`)}</section>`;
    function artifactsPart(d) {
        const a = d.artifacts, warn = { partial: ['info', 'The listing is not complete.', 'Names that are missing here can still exist.'], earlier: ['history', 'These files are from an earlier check.', 'The last check did not read a listing, so the current state is unknown.'] }[a.state];
        return `<section>${head('Artifacts', 'Names and metadata from the listing. MANTIS did not open any file.')}${warn ? notice(...warn) : ''}${a.items.length ? O.grid(`od-detail-files-${d.id}`, a.items, { ...ARTIFACT, heads: [...ARTIFACT_HEADS, 'Actions'], row: artifactRow(false), filters: artifactFilters })
            : a.state === 'empty' ? empty('empty', 'The listing was empty', `MANTIS read it on ${O.time(d.verification.checked_at)} and found no files.`) : empty('empty', 'The files are unknown', 'No listing was read. Search indexes report the address and no file list. This does not mean that the directory is empty.')}</section>`;
    }
    const RECORD = { offensive_ai_intel: 'aof-intel', c2_exposure: 'exposure-monitor', c2_hunting_catalog: 'c2-hunting-catalog', cti_articles: 'cti', vulnerability_intel: 'poc-index' };
    /** Opens the record in the module that holds it. No provider is asked. */
    function openRecord(ref) {
        const key = ref.detail.knowledge_record || (ref.source === 'malware_tools_knowledge' ? ref.detail.record : '');
        if (key) return window.KnowledgeBase.openEntity(key);
        document.querySelector(`.nav-item[data-tab="${RECORD[ref.source]}"]`)?.click();
        if (ref.source === 'vulnerability_intel') window.openPocIndexPane(ref.name);
        if (ref.source === 'cti_articles' && ref.detail.article) window.ctiOpenArticle(ref.detail.article);
    }
    function refRow(r) {
        const facts = [r.detail.publisher, r.detail.category, r.detail.status, r.detail.severity, r.detail.kev ? 'Known to be exploited' : '', r.detail.context].filter(v => typeof v === 'string' && v), link = r.source === 'offensive_ai_intel' ? safeUrl(r.url) : '';
        const target = r.detail.knowledge_record ? 'Threat Actor KB' : r.source_label;
        return `<tr><td class="infra-kind"><strong>${esc(r.name)}</strong><small>${esc(own(KINDS, r.kind, sentence(r.kind)))}${facts.length ? `, ${esc(facts.join(', ').slice(0, 300))}` : ''}</small></td><td>${esc(r.source_label)}${r.providers?.length ? `<small>From ${esc(r.providers.map(provider).join(', '))}</small>` : ''}</td>
            <td>${esc(sentence(r.matched_on))}${r.matched_value ? `<small class="hd-mono">${esc(r.matched_on === 'address' ? defangIoc(r.matched_value) : r.matched_value)}</small>` : ''}</td><td class="infra-note">${esc(r.statement)}</td><td>${r.reported_at ? when(r.reported_at) : muted('Not stated')}</td>
            <td><div class="sgm-row-actions">${r.detail.knowledge_record || Object.hasOwn(RECORD, r.source) || r.detail.record ? act('record', `Open in ${target}`, 'visibility', `data-key="${esc(r.id)}"`) : ''}${link ? `<a class="sgm-icon-btn" href="${esc(link)}" target="_blank" rel="noopener noreferrer" title="Open the published report" aria-label="Open the published report">${icon('open_in_new')}</a>` : ''}${act('case', 'Add to case', 'work_outline', `data-kind="reference" data-key="${esc(r.id)}" data-label="${esc(r.name)}"`)}</div></td></tr>`;
    }
    function intelligencePart(d) {
        const of = (...names) => d.references.filter(r => names.includes(r.evidence_class)), show = (id, items) => O.grid(`od-refs-${id}-${d.id}`, items, { many: 'references', heads: ['Name', 'Source', 'Matched on', 'What it means', 'Reported', 'Actions'], row: refRow, text: r => [r.name, r.source_label, r.statement].join(' '), filters: [{ key: 'kind', label: 'Kinds', of: r => [own(KINDS, r.kind, r.kind)] }, { key: 'source', label: 'Sources', of: r => [r.source_label] }], sort: { kind: ['Kind', (a, b) => compare(a.kind, b.kind)], date: ['Reported', (a, b) => compare(b.reported_at, a.reported_at)] } });
        const block = (id, title, text, items) => items.length ? `<section>${head(title, text)}${show(id, items)}</section>` : '';
        const failed = d.coverage.filter(c => c.kind === 'local' && c.status === 'unavailable').map(c => c.label);
        return `${notice('info', 'None of this is independently verified evidence.', 'It shows what sources state about the address, or which names are equal.')}${failed.length ? notice('warning', 'Not every source could be read.', `${failed.join(', ')}. No match there is unknown.`, 'is-warning') : ''}
            ${block('provider', 'Reported by providers', 'Labels that a search index gives the host.', of('provider_reported'))}${block('local', 'Records with this exact address', 'Local intelligence lists the address. The record can be about another service or an earlier user of the host.', of('local_intelligence'))}${block('name', 'Only a name or an identifier is equal', 'A file can have any name. An equal name identifies neither malware nor an actor.', of('unverified_association', 'observed_metadata'))}
            ${d.references.length ? '' : empty('empty', 'No references', 'No readable local source lists this address, and no name is equal to a known one. This does not show that the directory is harmless.')}`;
    }
    const CHANGE = { added: ['Added', 'low'], removed: ['Removed', 'medium'], changed: ['Changed', 'medium'], unknown: ['Unknown', 'neutral'] };
    const value = (f, v) => v == null ? 'not stated' : f.field === 'Size' ? formatBytes(v) : O.time(v);
    function comparison() {
        const c = state.compared;
        if (!c) return note('Comparing the two checks.');
        if (c.error) return `${notice('error', 'The comparison failed.', c.error, 'is-warning')}<div class="od-tools">${button('compare', 'Try Again', 'refresh')}</div>`;
        const row = i => { const [label, tone] = CHANGE[i.state]; return `<tr><td class="infra-kind"><code>${esc(i.name)}</code><small>${esc(i.category_label)}</small></td><td>${badge(tone, label)}</td><td>${i.fields.map(f => `<div>${esc(f.field)}: ${esc(value(f, f.before))} to ${esc(value(f, f.after))}</div>`).join('') || (i.size == null ? muted('No size stated') : esc(formatBytes(i.size)))}${i.note ? `<small>${esc(i.note)}</small>` : ''}</td></tr>`; };
        return `<div class="od-compared">${c.counts ? `<p class="vtr-note">${esc(['added', 'removed', 'changed', 'unknown', 'unchanged'].map(k => `${(c.counts[k] || 0).toLocaleString()} ${k}`).join(', '))}</p>` : ''}${c.note ? notice('info', '', c.note) : ''}
            ${c.items.length ? O.grid('od-compare', c.items, { many: 'differences', heads: ['Name', 'State', 'Details'], row, text: i => i.name, filters: [{ key: 'state', label: 'States', of: i => [CHANGE[i.state][0]] }] }) : c.counts ? note('Both listings show the same names, sizes and dates.') : ''}</div>`;
    }
    function timelinePart(d) {
        const h = d.history, option = (s, on) => `<option value="${s.id}"${on ? ' selected' : ''}>${esc(O.time(s.taken_at))}, ${esc(s.status === 'verified' ? plural(s.file_count, 'file') : s.status === 'incomplete' ? `${plural(s.file_count, 'file')}, not complete` : 'no listing')}</option>`;
        const [after, before] = state.pair || h.snapshots.slice(0, 2).map(s => s.id), select = (name, chosen) => `<label class="od-pick">${name === 'before' ? 'Earlier' : 'Later'} <select class="sigma-filter-select" data-od-compare="${name}">${h.snapshots.map(s => option(s, s.id === chosen)).join('')}</select></label>`;
        return `<section>${head('Compare two checks', 'Reads two saved listings. Nothing is requested again.', h.snapshots.length > 1 ? `<div class="od-tools">${select('before', before)}${select('after', after)}</div>` : '')}${h.snapshots.length > 1 ? comparison() : note(h.snapshots.length ? 'There is one saved check. A comparison needs two.' : 'MANTIS has not saved a listing of this directory. Only a direct check creates one.')}</section>
            <section>${head('Timeline', h.note)}${h.timeline.length ? O.grid(`od-timeline-${d.id}`, h.timeline, { many: 'events', heads: ['Time', 'Event', 'Details', 'Source'], text: e => [e.label, e.text, e.source].join(' '), filters: [{ key: 'source', label: 'Sources', of: e => [e.source] }], row: e => `<tr><td>${when(e.at)}</td><td>${esc(e.label)}</td><td class="infra-note">${esc(e.text)}</td><td>${esc(e.source)}</td></tr>` }) : note('No event is recorded.')}</section>`;
    }
    const READ = { match: 'Match', no_match: 'No match', unavailable: 'Could not be read', not_used: 'Not used', reported: 'Reported', confirmed: 'Listing confirmed' };
    const sourcesPart = d => `<section>${head('Where the record comes from')}${table(['Source', 'Kind', 'Search', 'Recorded'], d.provenance.map(p => `<tr><td>${esc(p.label)}</td><td>${esc(sentence(p.kind))}</td><td class="infra-kind"><code>${esc(p.kind === 'targeted' ? defangIoc(p.query) : p.query) || ''}</code></td><td>${when(p.recorded_at)}</td></tr>`).join(''))}</section>
        <section>${head('Sources that were read')}${table(['Source', 'State', 'Records', 'Data from'], d.coverage.map(c => `<tr><td>${esc(c.label)}</td><td>${esc(own(READ, c.status, sentence(c.status)))}</td><td>${c.status === 'unavailable' ? muted('Unknown') : esc(c.records)}</td><td>${when(c.as_of) || muted('Not stated')}</td></tr>`).join(''))}</section>
        <section>${head('Data governance', d.data_usage.note)}${rows([['Storage', d.data_usage.store ? 'Allowed' : 'Not clearly allowed'], ['Export', d.data_usage.export ? 'Allowed' : 'Not clearly allowed'], ['AI services', 'Never'], ['Sources without a clear permission', d.data_usage.closed.map(provider).join(', ')]])}</section>`;
    function detailPage() {
        const d = state.detail;
        if (d.restricted) return `<div>${button('back', 'Back', 'arrow_back')}</div>${empty('empty', 'This record is not shown', d.reason)}`;
        const numbers = { artifacts: d.artifacts.files, intelligence: d.references.length, timeline: d.history.timeline.length }, indexed = d.history.provider_reports.map(r => r.observed_at).filter(Boolean).sort().at(-1);
        const parts = { brief: briefPart, artifacts: artifactsPart, intelligence: intelligencePart, timeline: timelinePart, sources: sourcesPart };
        return `<div class="od-tools">${button('back', 'Back', 'arrow_back')}<span class="od-space"></span>${d.artifacts.items?.length ? button('save-listing', 'Save Listing as Evidence', 'inventory_2', `data-id="${d.id}" title="Saves names, sizes and dates in Evidence Collection. No file is downloaded"`) : ''}${button('case', 'Add to Case', 'work_outline', `data-kind="directory" data-label="${esc(d.identity.defanged)}"`)}${d.editable ? `${button('mark', d.bookmark ? 'Edit Bookmark' : 'Bookmark', d.bookmark ? 'star' : 'star_border', `data-id="${d.id}"`)}${button('review', d.review.value ? 'Edit Review' : 'Review', 'edit_note')}` : ''}</div>
            <div class="infra-seed"><div class="infra-seed-title"><code>${esc(d.identity.defanged)}</code>${copyBtn(d.identity.defanged, 'defanged address')}${badge(own(SCOPE_TONE, d.relevance.value, 'neutral'), d.relevance.label, d.relevance.statement)}${badge(own(STATUS_TONE, d.verification.status, 'neutral'), d.verification.label, d.verification.statement)}${d.review.value ? badge('neutral', d.review.label) : ''}</div>
            ${rows([['Reported role', `${d.role.label}${d.role.evidence_class === 'unknown' ? '' : `. ${own(CLASSES, d.role.evidence_class, 'Unknown')}`}`], ['Independently verified', 'No'], ['First observed by MANTIS', O.time(d.history.first_observed) || 'Never'], ['Last observed by MANTIS', O.time(d.history.last_observed) || 'Never'], ['Last investigated', O.time(d.history.last_investigated) || 'Never'], ['Newest provider observation', O.time(indexed) || 'Not stated'],
                ['Artifacts', filesCell(d) || 'Unknown, no listing was read'], ['IP address', d.identity.ip ? defangIoc(d.identity.ip) : 'Unknown'], ['Web server', d.identity.server], ['Country', d.identity.country], ['Page title', d.identity.title]])}
            ${d.review.note || d.bookmark ? `<div class="od-notes">${d.review.note ? `<p><strong>Review note</strong> ${esc(d.review.note)}</p>` : ''}${d.bookmark ? `<p><strong>Bookmark</strong> ${esc(d.bookmark.notes || 'No note')}</p>` : ''}</div>` : ''}</div>
            ${d.editable ? '' : notice('lock', 'Read only.', 'This record comes from an older version and has no owner. Find the address in an own hunt to review or bookmark it.')}
            <div class="pdr-switch infra-tabs" role="group" aria-label="Views of the directory">${Object.entries(PARTS).map(([id, label]) => `<button type="button" data-od="part" data-id="${id}" aria-pressed="${id === state.part}">${label}${numbers[id] === undefined ? '' : ` <span>${numbers[id].toLocaleString()}</span>`}</button>`).join('')}</div>
            <div class="infra-pane">${parts[state.part](d)}</div>`;
    }

    // ---- Page ----
    function render() {
        const root = pane();
        if (!root) return;
        const inside = state.detail || state.hunt, views = { directories: directoriesTab, artifacts: artifactsTab, hunts: huntsTab, bookmarks: bookmarksTab };
        root.setAttribute('data-ai-withheld', '');
        const evidence = state.tab === 'evidence' && !inside;
        root.innerHTML = `${window.MantisPageHeader.render({ tab: 'opendir', title: 'OpenDir Hunt & Evidence Collection', description: 'Open Directory Intelligence and authorized local Evidence Collection workbench.', actionsHtml: `<button type="button" class="sigma-btn-primary" data-od="${evidence ? 'collect' : 'new'}">${icon('add')} ${evidence ? 'New Collection' : 'New Hunt'}</button>` })}
            <div class="pdr-switch infra-tabs od-tabs" role="group" aria-label="OpenDir Hunt views">${Object.entries(TABS).map(([id, label]) => `<button type="button" data-od="tab" data-id="${id}" aria-pressed="${id === state.tab}">${label}</button>`).join('')}</div>
            <div class="vtr infra-view od-view" aria-live="polite">${state.error ? empty('error', 'The records could not be loaded', state.error, button('retry', 'Try Again', 'refresh')) : state.loading ? stateHtml('loading', 'Loading') : inside ? (state.detail ? detailPage() : huntPage()) : evidence ? '<div id="od-evidence"></div>' : `<div class="infra-pane">${views[state.tab]()}</div>`}</div>`;
        if (evidence) window.OpenDirEvidence.mount(document.getElementById('od-evidence'));
    }
    /** Runs a load. An answer that a newer action has replaced is dropped. */
    async function load(work, quiet = false) {
        const mine = ++asked;
        state.error = '';
        state.loading = !quiet;
        render();
        // On a narrow window an outer element scrolls instead of the page area.
        for (let box = quiet ? null : pane(); box; box = box.parentElement) box.scrollTop = 0;
        try { const apply = await work(); if (mine !== asked) return; apply(); } catch (error) { if (mine !== asked || error.message === 'signed out') return; state.error = error.message; }
        state.loading = false;
        render();
        watch();
    }
    const show = {
        directories: () => load(async () => { const open = ['association', 'review', 'excluded'].filter(s => state.lists[s]?.open), all = await Promise.all(['threat', ...open].map(s => api(`/directories?scope=${s}&limit=${LOAD}`))); return () => ['threat', ...open].forEach((s, i) => { state.lists[s] = { open: true, data: all[i] }; }); }, !!state.lists.threat),
        artifacts: () => load(async () => { const data = await api(`/files?scope=${state.fileScope}&limit=${FILES}`); return () => { state.files = data; }; }, true),
        hunts: () => load(async () => { const data = await api(`/jobs?limit=${LOAD}`); return () => { state.hunts = data; }; }, !!state.hunts),
        evidence: () => { asked += 1; clearTimeout(timer); Object.assign(state, { error: '', loading: false }); render(); },
        bookmarks: () => load(async () => { const data = await api('/watchlist'); return () => { state.marks = data; }; }, !!state.marks),
    };
    const openDirectory = (id, quiet = false) => load(async () => { const { directory } = await api(`/directories/${id}`); return () => { if (state.detail?.id !== directory.id) Object.assign(state, { part: 'brief', compared: null, pair: null }); state.detail = directory; }; }, quiet);
    const openHunt = (id, quiet = false) => load(async () => {
        const job = await api(`/jobs/${id}`), open = Object.keys(state.hunt?.job.id === id ? state.hunt.groups : {}), results = running(job) ? null : await api(`/jobs/${id}/results?limit=${LOAD}`), found = results ? await Promise.all(open.map(s => api(`/jobs/${id}/results?scope=${s}&limit=${LOAD}`))) : [];
        return () => { state.hunt = { job, results, groups: Object.fromEntries(found.map((f, i) => [open[i], f])) }; };
    }, quiet);
    const reload = () => state.detail ? openDirectory(state.detail.id, true) : state.hunt ? openHunt(state.hunt.job.id, true) : show[state.tab]();
    /** Asks MANTIS again while a hunt runs. */
    function watch() {
        clearTimeout(timer);
        const active = state.detail ? false : state.hunt ? running(state.hunt.job) : state.tab === 'hunts' && state.hunts?.items.some(running);
        if (active && visible() && !state.error) timer = setTimeout(() => { if (visible() && !state.detail) reload(); }, 3000);
    }

    // ---- Dialogs ----
    const field = (label, control) => `<label class="od-field"><span>${esc(label)}</span>${control}</label>`;
    const dialog = options => { const modal = openModal(options); modal.classList.add('od-modal'); modal.setAttribute('data-ai-withheld', ''); return modal; };
    const { button: formButton, submit } = window.CaseTools;
    const error = '<p class="cm-error" role="alert" hidden></p>', done = text => window.showNotification?.(text);
    const known = id => [state.detail, ...Object.values(state.lists).flatMap(l => l.data?.items || []), ...(state.marks?.items || []), ...(state.hunt?.results?.items || []), ...Object.values(state.hunt?.groups || {}).flatMap(g => g.items)].find(d => d && d.id === id);

    function markDialog(id) {
        const mark = known(id)?.bookmark;
        const modal = dialog({ title: mark ? 'Edit Bookmark' : 'Add Bookmark', body: `${error}${field('Note, optional', `<textarea class="hd-input" rows="4" maxlength="2000" autofocus>${esc(mark?.notes || '')}</textarea>`)}${note('Only you see the bookmark and the note.')}`, footer: `${mark ? formButton('Remove', 'delete', 'data-remove') : ''}${formButton('Save', '', 'data-save', 'primary')}` });
        modal.querySelector('[data-save]').addEventListener('click', event => submit(modal, event.currentTarget, async () => { await api(`/directories/${id}/watch`, 'POST', { notes: modal.querySelector('textarea').value }); modal.mantisClose(true); done('Bookmark saved.'); reload(); }));
        modal.querySelector('[data-remove]')?.addEventListener('click', () => { modal.mantisClose(true); unmark(id); });
    }
    async function unmark(id) {
        if (!await window.mantisConfirm({ title: 'Remove Bookmark', message: 'Remove the bookmark and its note? The directory record stays.', confirmText: 'Remove', danger: true })) return;
        try { await api(`/directories/${id}/watch`, 'DELETE'); done('Bookmark removed.'); } catch (problem) { window.showNotification?.(problem.message, 'error'); }
        reload();
    }
    function reviewDialog() {
        const { id, review } = state.detail, options = [['', 'Not reviewed'], ['confirmed_interest', 'Relevant'], ['false_positive', 'False positive']];
        const modal = dialog({ title: 'Review Directory', body: `${error}${field('Assessment', `<select class="hd-input" autofocus>${options.map(([v, l]) => `<option value="${v}"${v === (review.value || '') ? ' selected' : ''}>${l}</option>`).join('')}</select>`)}${field('Note, optional', `<textarea class="hd-input" rows="4" maxlength="500">${esc(review.note)}</textarea>`)}${note('A false positive moves to the review area. "Relevant" does not make a directory threat-related, because that needs a source.')}`, footer: formButton('Save Review', '', 'data-save', 'primary') });
        modal.querySelector('[data-save]').addEventListener('click', event => submit(modal, event.currentTarget, async () => { await api(`/directories/${id}/override`, 'POST', { override: modal.querySelector('select').value || null, note: modal.querySelector('textarea').value }); modal.mantisClose(true); done('Review saved.'); reload(); }));
    }
    function caseDialog({ kind, key, label }) {
        const { id, identity } = state.detail;
        window.CaseTools.addToCase({ open: 'evidence', items: [{ part: 'items', label, detail: kind === 'directory' ? '' : identity.defanged, data: { kind, id: key || '' } }], notice: 'MANTIS adds the source, the times and the limitations. The record stays unverified until an analyst confirms it in the case.', send: body => api(`/directories/${id}/case`, 'POST', body) });
    }
    /** Keys that the settings keep in this browser. IOC Search and Infra Search send them in the same way. */
    const browserKeys = (names = ['fofa', 'zoomeye', 'censys', 'shodan']) => Object.fromEntries(names.map(name => [name, (localStorage.getItem(`ioc_${name}_key`) || '').trim()]).filter(([, key]) => key));
    const KEY_STATES = { missing_key: 'No API key. Add it in Settings, API Keys', unreadable_key: 'The saved key cannot be read. Enter it again in Settings', browser_only: 'The key is only in this browser. Enter it again in Settings to save it for your account',
        missing_config: 'The key is set, but the server has no Censys organization ID (CENSYS_ORG_ID) for it' };
    const KEY_NOTES = { rejected: 'The provider did not accept this key', no_permission: 'The plan of this key did not allow the search' };
    const keyText = p => p.status !== 'ready' ? own(KEY_STATES, p.status, 'Not available') : `${p.key_note ? `${own(KEY_NOTES, p.key_note.problem, 'Problem with this key')} on ${O.time(p.key_note.at)}. ` : p.key_accepted_at ? `The provider accepted this key on ${O.time(p.key_accepted_at)}. ` : 'Key not verified. '}${p.key_source === 'server' ? 'Uses the key of the server. ' : ''}${p.may_store ? 'Records can be saved' : 'Not saved, available for one hour'}`;
    async function huntDialog() {
        const keys = browserKeys();
        try { state.status = await api('/status', 'POST', { keys }); } catch (problem) { return window.showNotification?.(problem.message, 'error'); }
        const { providers, direct_checks: direct } = state.status, form = { mode: 'keyword' }, modal = dialog({ title: 'New Hunt', body: '<div class="od-form"></div>', footer: formButton('Start Hunt', 'play_arrow', 'data-start', 'primary') }), box = modal.querySelector('.od-form');
        const TEXT = { keyword: 'Name of a file or folder on a listing page', global: 'Search text in the syntax of the provider. Empty uses the built-in listing patterns', targeted: 'Address of the directory' };
        const total = () => { const out = modal.querySelector('.od-cost'); if (out) { const n = [...modal.querySelectorAll('[data-provider]:checked')].reduce((sum, i) => sum + providers.find(p => p.provider === i.value).requests[form.mode === 'global' && !modal.querySelector('[name=query]').value.trim() ? 'global' : 'keyword'], 0); out.textContent = n ? `Up to ${plural(n, 'provider request')}. MANTIS does not contact the hosts in the answers.` : 'Select at least one provider.'; } };
        const choice = p => `<label class="od-choice"><input type="checkbox" data-provider value="${esc(p.provider)}"${p.status === 'ready' ? '' : ' disabled'}><span>${esc(p.label)}<small>${esc(keyText(p))}</small></span></label>`;
        const draw = () => { box.innerHTML = `${error}<div class="pdr-switch" role="group" aria-label="Kind of hunt">${Object.entries(MODES).filter(([m]) => direct || m !== 'targeted').map(([m, l]) => `<button type="button" data-od-mode="${m}" aria-pressed="${m === form.mode}">${l}</button>`).join('')}</div>${field(TEXT[form.mode], '<input class="hd-input" name="query" maxlength="2000" autocomplete="off">')}
            ${form.mode === 'targeted' ? `${field('Levels of subfolders, 0 to 6', '<input class="hd-input od-short" name="depth" type="number" min="0" max="6" value="0">')}<label class="od-choice"><input type="checkbox" name="confirm"><span>MANTIS may contact this server now<small>The server sees the address of this MANTIS. Only the listing is read, no file.</small></span></label>`
                : `<fieldset class="od-choices"><legend>Providers</legend>${providers.map(choice).join('')}</fieldset>${field('Country, two letters, optional', '<input class="hd-input od-short" name="country" maxlength="2">')}<p class="vtr-note od-cost"></p>`}`; total(); };
        draw();
        box.addEventListener('click', event => { const mode = event.target.closest('[data-od-mode]')?.dataset.odMode; if (mode && mode !== form.mode) { form.mode = mode; draw(); } });
        box.addEventListener('input', event => { if (event.target.name === 'query' && form.mode === 'targeted') box.querySelector('[name=confirm]').checked = false; total(); });
        modal.querySelector('[data-start]').addEventListener('click', event => submit(modal, event.currentTarget, async () => {
            const read = name => box.querySelector(`[name=${name}]`)?.value.trim() || '', targeted = form.mode === 'targeted', body = { mode: form.mode, query: read('query'), providers: [...box.querySelectorAll('[data-provider]:checked')].map(i => i.value) };
            if (!body.query && form.mode !== 'global') throw new Error(targeted ? 'Enter the address of the directory.' : 'Enter a name to search for.');
            if (targeted && !box.querySelector('[name=confirm]').checked) throw new Error('Confirm that MANTIS may contact this server.');
            if (!targeted && !body.providers.length) throw new Error('Select at least one provider.');
            if (targeted) Object.assign(body, { confirm_contact: true, max_depth: Number(read('depth')) || 0, query: body.query.replace(/^hxxp/i, 'http').replace(/\[\.\]/g, '.') });
            else if (read('country')) body.country = read('country').toUpperCase();
            if (!targeted) body.keys = browserKeys(body.providers);
            const job = await api('/jobs', 'POST', body);
            modal.mantisClose(true);
            done(job.deduplicated ? 'The same hunt is already running.' : 'Hunt started.');
            Object.assign(state, { tab: 'hunts', detail: null, hunt: null, back: null });
            openHunt(job.id);
        }));
    }

    // ---- Events ----
    const actions = {
        tab: ({ id }) => { if (id === 'evidence' && state.tab === id) window.OpenDirEvidence.leave(); Object.assign(state, { tab: id, detail: null, hunt: null }); show[id](); },
        part: ({ id }) => { state.part = id; render(); if (id === 'timeline' && !state.compared && state.detail.history.snapshots.length > 1) actions.compare(); },
        open: ({ id }) => openDirectory(Number(id)), hunt: ({ id }) => openHunt(id),
        back: () => { if (state.detail) { state.detail = null; state.compared = null; if (state.hunt) return openHunt(state.hunt.job.id, true); } state.hunt = null; show[state.tab](); },
        retry: () => reload(), new: huntDialog, collect: () => window.OpenDirEvidence.start(),
        'save-listing': async ({ id }) => { if (await window.OpenDirEvidence.listing(Number(id))) actions.tab({ id: 'evidence' }); }, mark: ({ id }) => markDialog(Number(id)), unmark: ({ id }) => unmark(Number(id)), review: reviewDialog, case: caseDialog,
        record: ({ key }) => { const ref = state.detail.references.find(r => r.id === key); if (ref) openRecord(ref); },
        cancel: async ({ id }) => { try { await api(`/jobs/${encodeURIComponent(id)}/cancel`, 'POST'); done('The hunt stops after the current request.'); } catch (problem) { window.showNotification?.(problem.message, 'error'); } reload(); },
        compare: async () => {
            const pick = name => Number(pane().querySelector(`[data-od-compare="${name}"]`).value), { id } = state.detail;
            const pair = state.pair = [pick('after'), pick('before')];
            let answer;
            try { answer = await api(`/directories/${id}/compare?before=${pair[1]}&after=${pair[0]}`); } catch (problem) { answer = { error: problem.message }; }
            if (state.detail?.id !== id || state.pair !== pair) return; // a newer choice is on its way
            const at = document.activeElement?.dataset.odCompare;
            state.compared = answer;
            if (state.part !== 'timeline') return;
            render();
            if (at) pane().querySelector(`[data-od-compare="${at}"]`)?.focus({ preventScroll: true });
        },
    };
    function bind(root) {
        if (root.dataset.odBound) return;
        root.dataset.odBound = '1';
        root.addEventListener('click', event => { const target = event.target.closest('[data-od]'); if (target && !target.disabled) actions[target.dataset.od]?.(target.dataset); });
        root.addEventListener('change', event => { if (event.target.dataset.odField === 'fileScope') { state.fileScope = event.target.value; state.files = null; show.artifacts(); } else if (event.target.dataset.odCompare) actions.compare(); });
        // `toggle` does not bubble. A group is loaded when it is opened for the first time.
        root.addEventListener('toggle', async event => {
            const { odGroup: scope, odFound: found } = event.target.dataset || {}, open = event.target.open;
            if (scope && open !== !!state.lists[scope]?.open) {
                state.lists[scope] = { ...state.lists[scope], open };
                if (open && !state.lists[scope].data) { try { state.lists[scope].data = await api(`/directories?scope=${scope}&limit=${LOAD}`); } catch (problem) { state.lists[scope].open = false; window.showNotification?.(problem.message, 'error'); } if (state.tab === 'directories' && !state.detail && !state.hunt) render(); }
            }
            const hunt = state.hunt;
            if (found && open && hunt && !hunt.groups[found]) { try { hunt.groups[found] = await api(`/jobs/${hunt.job.id}/results?scope=${found}&limit=${LOAD}`); } catch (problem) { window.showNotification?.(problem.message, 'error'); } if (state.hunt === hunt && !state.detail) render(); }
        }, true);
    }
    /** Opens one saved record from another module, for example from Infra Search. */
    window.openOpenDirRecord = id => { Object.assign(state, { hunt: null, back: null }); document.querySelector('.nav-item[data-tab="opendir"]')?.click(); openDirectory(Number(id)); };
    window.initOpenDir = () => { const root = pane(); if (!root) return; bind(root); reload(); };
    // Nothing of the previous person stays on the page or in memory.
    document.addEventListener('mantis:user-changed', () => {
        turn += 1; asked += 1;
        clearTimeout(timer);
        state = fresh();
        document.querySelector('.od-modal')?.mantisClose(true);
        document.querySelectorAll('#opendir-pane [data-obs-grid]').forEach(grid => grid.remove());
        const root = pane();
        if (root) { root.innerHTML = ''; if (visible()) window.initOpenDir(); }
    });
})();

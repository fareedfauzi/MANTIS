/**
 * What the commercial providers of this account say about an actor, a malware family, a CVE or a file, and their report lists.
 * Nothing is shown when no provider is configured, and nothing is requested before a click.
 * The answers stay on the page. data-ai-withheld keeps them out of AI requests, and a case gets only what the server allows.
 */
(() => {
    const M = window.MantisUtils, { escapeHtml: esc, icon, badge, getJson, stateHtml } = M;
    const { rows, more, table, external, list, has, sentence } = window.IocVirusTotal.ui;
    const API = '/api/enterprise', NAMES = window.IocEnterprise.LABELS;
    const na = '<span class="vtr-na">Not reported</span>';
    const day = value => value && !Number.isNaN(Date.parse(value)) ? M.formatDate(String(value).slice(0, 10)) : value || '';
    const button = (label, attrs, busy = false) => `<button type="button" class="sigma-btn-secondary hd-small" ${attrs}${busy ? ' disabled' : ''}>${busy ? `${icon('progress_activity', 'ms-spin')} ` : ''}${esc(label)}</button>`;
    const tags = values => ({ html: `<span class="vtr-tags">${values.slice(0, 12).map(v => `<span class="vtr-tag">${esc(v)}</span>`).join('')}${values.length > 12 ? `<details><summary>${values.length - 12} more</summary>${values.slice(12).map(v => `<span class="vtr-tag">${esc(v)}</span>`).join('')}</details>` : ''}</span>` });
    const configured = () => window.MantisEnterprise?.configured() || [];
    const NOUN = { actor: 'this threat actor', malware: 'this malware family', vulnerability: 'this CVE', file: 'this file' };
    const FROM = { name: '', alias: 'The provider lists this name as an alias', local_alias: 'Matches an alias from another source. Check that it is the same', similar: 'Similar name only' };

    async function ask(provider, path, body) {
        let answer;
        try {
            answer = await getJson(`${API}/${provider}/${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...body, vt_key: provider === 'gti' ? window.MantisEnterprise.vtKey() : '' }) });
        } catch (error) { answer = { lookup_status: 'error', note: error.message }; }
        // A request can change what is known about the connection and the capabilities.
        if (answer.lookup_status) window.MantisEnterprise.reload();
        if (answer.lookup_status === 'no_records') return { items: [], cursor: '' };
        return answer.lookup_status ? { error: answer.note || 'The request failed.' } : { items: list(answer.items), cursor: answer.cursor || '', total: answer.total };
    }

    // ---- Add to Case ----
    /** The case gets a reference. The assessment is added by the server, and only after the analyst confirmed the license. */
    function addToCase(provider, kind, record) {
        const T = window.CaseTools, assessed = list(record.assessment).length > 0, title = record.name || record.title;
        const modal = T.addToCase({
            open: 'evidence', items: [{ part: 'evidence', label: title, detail: `${NAMES[provider]}, reference with link and time of retrieval`, data: { kind: 'intelligence', title, source: provider, record_id: `${kind}:${record.id}`, snapshot: {} } }],
            notice: 'Commercial intelligence. The case keeps no text of the provider, and the record stays out of exports and AI requests. Your context below is visible to everyone who can read the case.',
            send: body => {
                if (modal.querySelector('[name="keep_assessment"]')?.checked) body.evidence = body.evidence.map(e => ({ ...e, snapshot: { keep_assessment: true } }));
                return T.api('/add', 'POST', body);
            }
        });
        if (assessed) modal.querySelector('.cm-pick').insertAdjacentHTML('afterend', `<label class="hd-check enx-license"><input type="checkbox" name="keep_assessment"> Also save the assessment (${esc(record.assessment.map(a => a.label.toLowerCase()).join(', '))}). My license allows this.</label>`);
    }

    // ---- One subject on a page ----
    const memory = new Map(); // subject and provider -> { busy, error, items, related, open }
    const mounts = new Set();
    const keyOf = (subject, provider) => `${provider}|${subject.kind}|${subject.name.toLowerCase()}`;

    const reportTable = (provider, items) => table(['Title', 'Type', 'Published', ''], items.map(r => `<tr><td><strong>${esc(r.title) || na}</strong></td><td>${esc(sentence(r.type || '')) || na}</td><td>${esc(day(r.published)) || na}</td><td class="enx-acts">${external(r.url, 'Open')}
        <button type="button" class="tgm-more" data-enx="case-report" data-provider="${provider}" data-id="${esc(r.id)}">Add to Case</button></td></tr>`).join(''));
    const nameTable = items => table(['Name', 'Type', 'Source', 'Updated', ''], items.map(r => `<tr><td><strong>${esc(r.title || r.id)}</strong>${list(r.aliases).length ? `<br><small>${esc(r.aliases.slice(0, 5).join(', '))}</small>` : ''}</td><td>${esc(sentence(r.type || '')) || na}</td><td>${esc(r.origin) || na}</td><td>${esc(day(r.updated || r.published)) || na}</td><td>${external(r.url, 'Open')}</td></tr>`).join(''));
    const valueTable = items => table(['Value', 'Type', 'Details', 'Updated'], items.map(r => `<tr><td class="vtr-mono">${esc(r.value)}</td><td>${esc(sentence(r.type || '')) || na}</td><td>${esc(r.detail) || na}</td><td>${esc(day(r.updated)) || na}</td></tr>`).join(''));

    function relatedHtml(provider, record, relation, label, r) {
        if (!r) return '';
        const body = r.items?.length ? (relation === 'reports' || relation === 'notes' ? reportTable(provider, r.items) : 'value' in r.items[0] ? valueTable(r.items) : nameTable(r.items)) : r.busy || r.error ? '' : `<p class="vtr-note">${esc(NAMES[provider])} lists none.</p>`;
        return `<div class="enx-related"><h4>${esc(label)}${has(r.total) ? ` <small>${esc(Number(r.total).toLocaleString())} at the provider</small>` : ''}</h4>${body}${r.error ? `<p class="vtr-note is-warn" role="alert">${esc(r.error)}</p>` : ''}
            ${r.busy ? `<p class="vtr-note">${icon('progress_activity', 'ms-spin')} Loading</p>` : r.cursor ? button('Load More', `data-enx="related" data-provider="${provider}" data-id="${esc(record.id)}" data-relation="${relation}"`) : ''}</div>`;
    }

    function recordHtml(p, record, entry, first) {
        const relations = Object.entries(p.related?.[record.kind] || {}), id = `${p.provider}:${record.id}`, open = entry.open.has(id) ? entry.open.get(id) : first && record.match !== 'similar';
        const facts = list(record.facts).filter(f => list(f.value).length), found = entry.related[record.id] || {};
        const chips = list(record.assessment).slice(0, 2).map(a => `${a.label}: ${a.value}`).join(' · ');
        return `<details class="vtr-more enx-record" data-enx-record="${esc(id)}"${open ? ' open' : ''}><summary><strong>${esc(record.kind === 'file' ? 'File record' : record.name)}</strong> <span>${esc(chips || FROM[record.match] || '')}</span></summary><div>
            ${FROM[record.match] ? `<p class="vtr-note${record.match === 'alias' ? '' : ' is-warn'}">${esc(FROM[record.match])}.</p>` : ''}
            ${rows([...list(record.assessment).map(a => [a.label, a.value]), ...list(record.dates).map(d => [d.label, day(d.value)])])}
            ${record.summary ? `<p class="enx-summary">${esc(record.summary)}</p>` : ''}
            ${rows([list(record.aliases).length ? ['Aliases', tags(record.aliases)] : ['', ''], ...facts.map(f => [f.label, f.value.length === 1 ? String(f.value[0]) : tags(f.value)])])}
            <div class="vtr-actions">${window.CaseTools && record.match !== 'similar' ? button('Add to Case', `data-enx="case" data-provider="${p.provider}" data-id="${esc(record.id)}"`) : ''}${record.url ? `<a class="sigma-btn-secondary hd-small" href="${esc(M.safeUrl(record.url))}" target="_blank" rel="noopener noreferrer">Open at Provider</a>` : ''}</div>
            ${relations.length ? `<div class="vtr-actions enx-relations"><span>Load related</span>${relations.map(([relation, label]) => button(label, `data-enx="related" data-provider="${p.provider}" data-id="${esc(record.id)}" data-relation="${relation}"`, found[relation]?.busy)).join('')}</div>` : ''}
            ${relations.map(([relation, label]) => relatedHtml(p.provider, record, relation, label, found[relation])).join('')}</div></details>`;
    }

    function providerHtml(subject, p) {
        const entry = memory.get(keyOf(subject, p.provider)), items = entry?.items, refused = p.profiles[subject.kind] === 'restricted';
        const exact = list(items).filter(r => r.match !== 'similar'), similar = list(items).filter(r => r.match === 'similar');
        const text = entry?.busy ? 'Asking the provider' : items ? (exact.length ? `${exact.length} record${exact.length === 1 ? '' : 's'}` : `No record of ${NOUN[subject.kind]}`) : refused ? 'Your access does not include this' : 'Not requested';
        return `<div class="enx-provider"><div class="enx-head"><span><strong class="provider-with-logo">${window.MantisProviderLogo(p.provider)}${esc(NAMES[p.provider])}</strong> <small>${esc(text)}</small></span>${items ? '' : button('Look Up', `data-enx="lookup" data-provider="${p.provider}" aria-label="Look up at ${esc(NAMES[p.provider])}"`, entry?.busy)}</div>
            ${entry?.error ? `<p class="vtr-note is-warn" role="alert">${esc(entry.error)}</p>` : ''}
            ${exact.map((r, i) => recordHtml(p, r, entry, i === 0)).join('')}
            ${similar.length ? more('Similar names, not confirmed', `<p class="vtr-note">These records only have a similar name. They can describe something else.</p>${similar.map(r => recordHtml(p, r, entry, false)).join('')}`, String(similar.length)) : ''}</div>`;
    }

    function draw(mount) {
        const { el, subject, heading } = mount;
        const providers = configured().filter(p => p.profiles[subject.kind]);
        if (!providers.length) { el.replaceChildren(); el.hidden = true; return; }
        el.hidden = false;
        el.innerHTML = `${heading ? `<h4 class="mantis-section">${esc(heading)}</h4>` : ''}<div class="vtr enx">${providers.map(p => providerHtml(subject, p)).join('')}
            <p class="vtr-note">Each request uses your own subscription. Scores and words are those of the provider${subject.kind === 'vulnerability' ? ' and are not CVSS, EPSS or KEV' : ''}. The records stay on this page and are not sent to AI services.</p></div>`;
    }
    /** Pages that were closed or drawn again are forgotten here. */
    function drawAll() { for (const mount of mounts) if (mount.el.isConnected) draw(mount); else mounts.delete(mount); }

    async function lookup(subject, provider) {
        const key = keyOf(subject, provider), entry = { busy: true, related: {}, open: new Map() };
        memory.set(key, entry);
        drawAll();
        const answer = await ask(provider, 'profile', { kind: subject.kind, name: subject.name, aliases: subject.aliases });
        if (memory.get(key) !== entry) return;
        entry.busy = false; entry.error = answer.error; entry.items = answer.items;
        drawAll();
    }
    async function related(subject, provider, id, relation) {
        const entry = memory.get(keyOf(subject, provider)), record = entry?.items?.find(r => r.id === id);
        if (!record) return;
        const all = entry.related[id] ||= {}, before = all[relation];
        if (before?.busy || before?.items && !before.cursor && !before.error) return;
        const now = all[relation] = { items: before?.items || [], cursor: before?.cursor || '', total: before?.total, busy: true };
        entry.open.set(`${provider}:${id}`, true);
        drawAll();
        const answer = await ask(provider, 'related', { kind: subject.kind, id, relation, name: record.name, cursor: now.cursor });
        now.busy = false; now.error = answer.error;
        if (!answer.error) { now.items = [...now.items, ...answer.items]; now.cursor = answer.items.length ? answer.cursor : ''; now.total = answer.total ?? now.total; }
        drawAll();
    }

    /** Shows the providers for one subject in `el`. kind: actor, malware, vulnerability or file. */
    function mount(el, { kind, name, aliases = [], heading = 'Enterprise Intelligence' }) {
        if (!el || !name) return;
        for (const old of mounts) if (old.el === el || !old.el.isConnected) mounts.delete(old);
        const entry = { el, heading, subject: { kind, name: String(name).trim().slice(0, 200), aliases: list(aliases).map(String).slice(0, 60) } };
        el.dataset.aiWithheld = '';
        if (!el.enxBound) {
            el.enxBound = true;
            el.addEventListener('click', event => {
                const control = event.target.closest('[data-enx]'), { subject } = el.enxMount;
                if (!control || control.disabled) return;
                const { enx: action, provider, id, relation } = control.dataset, saved = memory.get(keyOf(subject, provider));
                if (action === 'lookup') lookup(subject, provider);
                else if (action === 'related') related(subject, provider, id, relation);
                else if (action === 'case') addToCase(provider, subject.kind, saved.items.find(r => r.id === id));
                else if (action === 'case-report') addToCase(provider, 'report', Object.values(saved.related).flatMap(r => Object.values(r)).flatMap(r => r.items).find(r => r.id === id));
                // The control was drawn again. The keyboard focus stays in the section.
                if (!control.isConnected && !document.querySelector('.mantis-modal [data-save]')) { el.tabIndex = -1; el.focus({ preventScroll: true }); }
            });
            el.addEventListener('toggle', event => {
                const id = event.target.dataset?.enxRecord;
                if (id) memory.get(keyOf(el.enxMount.subject, id.split(':')[0]))?.open.set(id, event.target.open);
            }, true);
        }
        el.enxMount = entry;
        mounts.add(entry);
        draw(entry);
    }

    // ---- CTI Articles, Enterprise Reports ----
    const $ = id => document.getElementById(id);
    const freshList = () => ({ provider: '', query: '', items: null, cursor: '', total: undefined, busy: false, error: '', run: 0 });
    let library = freshList();
    const withReports = () => configured().filter(p => p.reports && p.reports !== 'not_built');
    const LIST_NOTE = { crowdstrike_intel: 'The search looks in the whole report entry at CrowdStrike.', recorded_future_intel: 'Analyst notes of the last 12 months. The search compares the title.', gti: 'The search looks in the report entries of Google Threat Intelligence.' };

    function reportRow(r) {
        const names = [...new Set([...list(r.actors), ...list(r.malware), ...list(r.tags)])], shown = names.slice(0, 6);
        return `<article class="ca-row ca-row-text"><div class="ca-main"><h3>${M.safeUrl(r.url) ? `<a href="${esc(M.safeUrl(r.url))}" target="_blank" rel="noopener noreferrer">${esc(r.title || r.id)} ${icon('open_in_new')}</a>` : esc(r.title || r.id)}</h3>
            <div class="ca-meta"><span>${esc(r.author || NAMES[library.provider])}</span>${r.published ? `<time datetime="${esc(r.published)}">${esc(day(r.published))}</time>` : ''}${r.type ? `<span>${esc(sentence(r.type))}</span>` : ''}${r.updated && day(r.updated) !== day(r.published) ? `<span>Updated ${esc(day(r.updated))}</span>` : ''}<button type="button" class="tgm-more" data-er-case="${esc(r.id)}">Add to Case</button></div>
            ${shown.length ? `<div class="kr-tags">${shown.map(t => badge('status', t)).join('')}${names.length > shown.length ? `<span class="hd-muted">+${names.length - shown.length} more</span>` : ''}</div>` : ''}</div></article>`;
    }
    function drawLibrary() {
        const box = $('er-list'), { items, busy, error, cursor, total, query } = library;
        if (!box) return;
        $('er-submit').disabled = busy;
        box.setAttribute('aria-busy', String(busy));
        $('er-note').textContent = `${LIST_NOTE[library.provider] || ''} MANTIS shows titles, dates and links. Read the text at the provider.`;
        $('er-count').textContent = items?.length ? `${items.length.toLocaleString()} shown${has(total) ? ` of ${Number(total).toLocaleString()}` : ''}${query ? ` for “${query}”` : ', newest first'}` : '';
        if (!items?.length) {
            box.innerHTML = busy ? stateHtml('loading', 'Loading reports') : error ? stateHtml('error', 'Reports could not be loaded', error, button('Try Again', 'data-er="retry"'))
                : items ? stateHtml('search', 'No matching reports', query ? 'Try other words.' : 'The provider lists no reports for your account.') : stateHtml('empty', 'No reports loaded', 'Search for words, or leave the field empty to list the newest. Each search is one request of your subscription.');
            return;
        }
        box.innerHTML = `${items.map(reportRow).join('')}${error ? `<p class="hd-alert error" role="alert">${icon('error')} <span>${esc(error)}</span></p>` : ''}${cursor ? `<div class="kr-actions">${button(busy ? 'Loading' : 'Load More', 'data-er="more"', busy)}</div>` : ''}`;
    }
    async function loadReports(next = false) {
        const run = library.run + 1, before = library;
        library = next ? { ...before, busy: true, error: '', run } : { ...freshList(), provider: $('er-provider').value, query: $('er-search').value.trim(), busy: true, run };
        drawLibrary();
        const answer = await ask(library.provider, 'reports', { query: library.query, cursor: library.cursor });
        if (library.run !== run) return;
        library.busy = false;
        library.error = answer.error || '';
        if (!answer.error) Object.assign(library, { items: [...(next ? before.items : []), ...answer.items], cursor: answer.items.length ? answer.cursor : '', total: answer.total });
        drawLibrary();
    }
    /** The tab exists only when a configured provider has reports. */
    function drawTab() {
        const tab = $('cti-enterprise-tab'), select = $('er-provider'), providers = withReports();
        if (!tab) return;
        tab.hidden = !providers.length;
        if (!providers.length && !$('enterprise-reports').hidden) window.ctiSetView?.('articles');
        const chosen = select.value;
        select.innerHTML = providers.map(p => `<option value="${p.provider}">${esc(NAMES[p.provider])}${p.reports === 'restricted' ? ' (not in your access)' : ''}</option>`).join('');
        if (providers.some(p => p.provider === chosen)) select.value = chosen;
        else { library = { ...freshList(), provider: select.value, run: library.run + 1 }; drawLibrary(); }
    }
    $('er-form')?.addEventListener('submit', event => { event.preventDefault(); if (!library.busy) loadReports(); });
    $('er-provider')?.addEventListener('change', event => { library = { ...freshList(), provider: event.target.value, run: library.run + 1 }; drawLibrary(); });
    $('er-list')?.addEventListener('click', event => {
        const control = event.target.closest('[data-er], [data-er-case]');
        if (!control) return;
        if (control.dataset.erCase) return addToCase(library.provider, 'report', library.items.find(r => r.id === control.dataset.erCase));
        loadReports(control.dataset.er === 'more');
    });

    // Another account or another key: what is on the page must go.
    document.addEventListener('mantis:enterprise-key', () => {
        memory.clear();
        library = { ...freshList(), provider: $('er-provider')?.value || '', run: library.run + 1 };
        drawAll(); drawLibrary();
    });
    document.addEventListener('mantis:enterprise-changed', () => { drawAll(); drawTab(); });

    window.EnterpriseIntel = { mount, addToCase, configured, supports: kind => configured().some(p => p.profiles[kind]), openReports: () => { drawTab(); drawLibrary(); $('er-search').focus({ preventScroll: true }); }, name: provider => NAMES[provider] || '' };
    drawTab();
})();

// Threat Actors and Malware & Tools: one page, card and dossier for both sections.
(function () {
    const { escapeHtml: esc, icon, badge, stateHtml, openModal, formatDate, safeUrl, copyText, plainText, markdown, country, countries, countryOption, COUNTRY_SELECT } = window.MantisUtils;
    const PAGE_SIZE = 24;
    const $ = id => document.getElementById(id);
    const base = () => (typeof API_BASE === 'string' ? API_BASE : '');
    const tipKey = () => (localStorage.getItem('ioc_tip_key') || '').trim();
    const tipHeaders = () => (tipKey() ? { 'x-tip-key': tipKey() } : {});

    const SECTIONS = {
        'threat-actor': { title: 'Threat Actors', icon: 'groups', noun: 'records', search: 'Search name, alias, country or description',
            text: 'Search threat groups and surveillance vendors by name, alias and suspected origin.',
            sources: { misp: 'MISP Galaxy', '360net': '360.net', microsoft: 'Microsoft', tidal: 'Tidal Cyber', kaspersky: 'Kaspersky TIP' } },
        'malware-tools': { title: 'Malware & Tools', icon: 'bug_report', noun: 'records', search: 'Search name, alias, type or description',
            text: 'Search malware families, tools and remote management software.', sources: { misp: 'MISP Galaxy', malpedia: 'Malpedia' } },
    };
    const SELECTS = { type: ['Type', 'All types'], platform: ['Platform', 'All platforms'], country: ['Suspected origin', 'All origins'], sector: ['Targeted sector', 'All sectors'], region: ['Region', 'All regions'] };
    // Filters behind the links and saved positions of the former sub-pages.
    const ROUTES = {
        'threat-actor': { source: 'misp', type: 'Threat group' }, '360net': { source: '360net' }, 'microsoft-activity-group': { source: 'microsoft' },
        'tidal-groups': { source: 'tidal' }, 'surveillance-vendor': { type: 'Surveillance vendor' }, kaspersky: { source: 'kaspersky' },
        tool: { type: 'Tool' }, rat: { type: 'Remote access trojan' }, ransomware: { type: 'Ransomware' }, botnet: { type: 'Botnet' }, android: { source: 'misp', platform: 'Android' },
        'rmm-tool': { type: 'Remote management tool' }, stalkerware: { type: 'Stalkerware' }, 'exploit-kit': { type: 'Exploit kit' }, cryptominers: { type: 'Cryptominer' }, tds: { type: 'Traffic distribution system' },
        'malpedia-win': { source: 'malpedia', platform: 'Windows' }, 'malpedia-elf': { source: 'malpedia', platform: 'Linux' }, 'malpedia-osx': { source: 'malpedia', platform: 'macOS' },
        'malpedia-apk': { source: 'malpedia', platform: 'Android' }, 'malpedia-scripts': { source: 'malpedia', platform: 'Scripts' }, 'malpedia-other': { source: 'malpedia' },
    };
    const state = { section: 'threat-actor', filters: {}, page: 1, results: [], request: 0, dossier: 0 };

    async function getJson(path, headers = {}) {
        const res = await fetch(`${base()}${path}`, { headers });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw Object.assign(new Error(typeof body.detail === 'string' ? body.detail : `The request failed (HTTP ${res.status}).`), { status: res.status });
        return body;
    }
    const failText = error => error.message === 'Failed to fetch' ? 'MANTIS could not be reached.' : error.message;

    // ---- Card, shared by both sections ----
    function card(record, index) {
        const types = record.types.filter(type => type !== 'Threat group');
        const facts = [...[...types, ...record.platforms].map(esc), ...record.countries.map(c => country(c))].join(', ');
        const also = record.matched_alias ? [record.matched_alias, ...record.aliases.filter(a => a !== record.matched_alias)] : record.aliases;
        return `<article class="sigma-rule-card tgm-card kb-card" role="button" tabindex="0" data-kb-card="${index}"${record.source === 'kaspersky' ? ' data-ai-withheld' : ''}>
            <h3 class="sigma-rule-card-title">${esc(record.name)}</h3>
            ${facts ? `<p class="kb-facts">${facts}</p>` : ''}
            ${also.length ? `<p class="hd-muted kb-aliases">Also known as ${esc(also.slice(0, 4).join(', '))}${also.length > 4 ? ` and ${also.length - 4} more` : ''}</p>` : ''}
            ${record.description && !record.types.some(t => t.toLowerCase() === record.description.toLowerCase()) ? `<p class="sigma-rule-card-desc">${esc(record.description.slice(0, 400))}</p>` : ''}
            <p class="hd-muted tgm-card-end">${esc(record.source_label)}</p></article>`;
    }

    // ---- Page ----
    function drawShell() {
        const section = SECTIONS[state.section];
        const pane = $('galaxy-pane');
        pane.dataset.section = state.section;
        pane.innerHTML = `<header class="page-header"><div class="page-header-main">
                <div class="page-header-title-row"><span class="material-symbols-outlined page-header-icon" aria-hidden="true">${section.icon}</span><h1 class="page-header-title">${esc(section.title)}</h1></div>
                <p class="page-header-description">${esc(section.text)}</p></div></header>
            <div class="sigma-content-area">
                <div class="tabs-stack" id="kb-sources"></div>
                <div class="tgm-toolbar"><div class="sigma-search-wrap">${icon('search')}<input type="text" id="galaxy-search" class="sigma-search-input" placeholder="${section.search}" aria-label="${section.search}"></div>
                    ${Object.entries(SELECTS).map(([name, [label]]) => `<select class="sigma-filter-select${name === 'country' ? ' country-select' : ''}" data-kb-filter="${name}" aria-label="${label}" hidden></select>`).join('')}
                    <button type="button" class="sigma-btn-secondary hd-tool" data-kb="reset">Reset</button></div>
                <div id="galaxy-grid" class="sigma-rules-grid hd-even-grid hd-grid-4"></div>
                <div id="galaxy-pager" class="sigma-pagination-bar tgm-pager" style="display: none;"><span class="sigma-pagination-info"></span><div class="sigma-pagination-controls"></div></div>
            </div>`;
        let timer;
        $('galaxy-search').addEventListener('input', () => {
            clearTimeout(timer);
            state.request++;
            showPending();
            const input = $('galaxy-search');
            timer = setTimeout(() => { if (input.isConnected) load(1); }, 300);
        });
        pane.querySelectorAll('[data-kb-filter]').forEach(select => select.addEventListener('change', () => {
            clearTimeout(timer);
            state.filters[select.dataset.kbFilter] = select.value;
            load(1);
        }));
    }

    function showPending() {
        state.results = [];
        $('galaxy-grid').setAttribute('aria-busy', 'true');
        $('galaxy-grid').innerHTML = stateHtml('loading', 'Refreshing records');
        $('galaxy-pager').style.display = 'none';
    }

    function drawFilters(filters, available = []) {
        const sources = SECTIONS[state.section].sources;
        const counts = Object.fromEntries(filters.source.map(o => [o.value, o.count]));
        const total = filters.source.reduce((sum, o) => sum + o.count, 0);
        const missing = Object.entries(sources).filter(([value]) => !available.includes(value)).map(([, label]) => label);
        const chip = (value, label, count) => `<button type="button" class="sigma-nav-tab ${(state.filters.source || '') === value ? 'active' : ''}" data-kb-source="${value}" aria-pressed="${(state.filters.source || '') === value}"><span>${esc(label)}</span>${count === undefined ? '' : `<span class="kb-count">${count.toLocaleString()}</span>`}</button>`;
        $('kb-sources').innerHTML = `<div class="mantis-tabs sigma-nav-tabs" role="group" aria-label="Source">${chip('', 'All sources', total)}${Object.entries(sources).map(([value, label]) => chip(value, label, counts[value] ?? (available.includes(value) ? 0 : undefined))).join('')}</div><p class="hd-muted">Counts are source records.${missing.length && available.length ? ` No local records from ${esc(missing.join(', '))}.` : ''}</p>`;
        for (const [name, [, all]] of Object.entries(SELECTS)) {
            const select = document.querySelector(`[data-kb-filter="${name}"]`), current = state.filters[name] || '';
            const options = filters[name] || [];
            // A filter with a single value cannot narrow anything.
            select.hidden = !current && options.length < 2;
            const label = name === 'country' ? countryOption : esc;
            select.innerHTML = `${name === 'country' ? COUNTRY_SELECT : ''}<option value="">${all}</option>${options.map(o => `<option value="${esc(o.value)}">${label(`${o.value} (${o.count.toLocaleString()})`)}</option>`).join('')}${current && !options.some(o => o.value === current) ? `<option value="${esc(current)}">${label(`${current} (0)`)}</option>` : ''}`;
            select.value = current;
        }
    }

    async function load(page = 1) {
        if (!$('galaxy-grid')) return;
        const request = ++state.request, grid = $('galaxy-grid'), section = state.section;
        const query = $('galaxy-search').value.trim();
        const active = Object.fromEntries(Object.entries(state.filters).filter(([, v]) => v));
        const locked = active.source === 'kaspersky' && !tipKey() && !window.MantisApiKeysUI.keyState('tip').usable;
        showPending();
        try {
            const params = new URLSearchParams({ q: query, limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE, ...active });
            const data = await getJson(`/api/knowledge/${section}?${params}`, tipHeaders());
            if (request !== state.request) return;
            Object.assign(state, { page, results: data.results });
            sessionStorage.setItem('mantis_kb', JSON.stringify({ section, filters: state.filters }));
            drawFilters(data.filters, data.available_sources);
            grid.innerHTML = data.results.length ? data.results.map(card).join('')
                : locked ? stateHtml('empty', 'Kaspersky TIP needs an API key', `Its actor profiles come from the Kaspersky Threat Intelligence Portal. ${window.MantisApiKeysUI.keyState('tip').text}`, '<button type="button" class="sigma-btn-secondary" data-kb="keys">Open Settings</button>')
                    : query || Object.keys(active).length ? stateHtml('search', 'No matching records', 'Try a different search or reset the filters.')
                        : stateHtml('error', 'No records available', 'The intelligence sources have not been downloaded yet.');
            window.renderPager($('galaxy-pager'), { page, pageSize: PAGE_SIZE, total: data.total, noun: SECTIONS[section].noun,
                onGo: next => load(next).then(() => $('galaxy-pane').scrollIntoView({ block: 'start' })) });
        } catch (error) {
            if (request !== state.request) return;
            state.results = [];
            if (!$('kb-sources').innerHTML) drawFilters({ source: [] });
            document.querySelectorAll('[data-kb-source]').forEach(b => b.classList.toggle('active', b.dataset.kbSource === (state.filters.source || '')));
            grid.innerHTML = stateHtml('error', 'Records could not be loaded', failText(error), '<button type="button" class="sigma-btn-secondary" data-kb="retry">Try Again</button>');
            $('galaxy-pager').style.display = 'none';
        } finally {
            if (request === state.request) grid.removeAttribute('aria-busy');
        }
    }

    /** Opens a section. `route` is the category of a former sub-page, or empty for everything. */
    function open(section, route = '', query = '') {
        state.dossier++;
        state.section = SECTIONS[section] ? section : 'threat-actor';
        let saved = {};
        if (route === 'saved') try { saved = JSON.parse(sessionStorage.getItem('mantis_kb')) || {}; } catch { /* start unfiltered */ }
        state.filters = { ...(saved.section === state.section ? saved.filters : ROUTES[route]) };
        state.results = [];
        drawShell();
        $('galaxy-search').value = query;
        return load(1);
    }

    // ---- Dossier ----
    const sectionHtml = (title, html) => html ? `<h4 class="mantis-section">${title}</h4>${html}` : '';
    const factList = facts => facts?.length ? `<dl class="hd-meta-list">${facts.map(f => `<dt>${esc(f.label)}</dt><dd>${f.values.map(v => safeUrl(v) ? `<a class="tgm-link" href="${esc(safeUrl(v))}" target="_blank" rel="noopener noreferrer">${esc(v)}</a>` : /^(suspected origin|active in|countr)/i.test(f.label) ? countries(v, { known: true }) : esc(v)).join(', ')}</dd>`).join('')}</dl>` : '';
    const MAX_LIST = 12;
    /** Long lists show their first entries; the rest opens on request. */
    const folded = (items, draw, wrap) => wrap(items.slice(0, MAX_LIST).map(draw).join('')) + (items.length > MAX_LIST ? `<details class="kb-more"><summary>Show ${items.length - MAX_LIST} more</summary>${wrap(items.slice(MAX_LIST).map(draw).join(''))}</details>` : '');
    const rows = html => `<ul class="kb-list">${html}</ul>`;
    const referenceRow = ref => `<li><a class="tgm-link" href="${esc(ref.url)}" target="_blank" rel="noopener noreferrer" title="${esc(ref.url)}">${esc(ref.title)} ${icon('open_in_new')}</a>${ref.title === ref.domain ? '' : `<span class="hd-muted">${esc(ref.domain)}</span>`}</li>`;
    function relatedRow(item) {
        const note = item.direction
            ? [`${item.subject} / ${item.relation} / ${item.object}`, item.asserting_source, ...(item.tags || [])].filter(Boolean).join(' · ')
            : [item.type, item.source_label].filter(Boolean).join(', ');
        const name = item.key ? `<button type="button" class="tgm-more" data-kb-entity="${esc(item.key)}">${esc(item.name)}</button>`
            : item.technique ? `<a class="tgm-link" href="https://attack.mitre.org/techniques/${esc(item.technique.replace('.', '/'))}/" target="_blank" rel="noopener noreferrer">${esc(item.technique)} ${esc(item.name)} ${icon('open_in_new')}</a>` : `<span>${esc(item.name)}</span>`;
        return `<li>${name}<span class="hd-muted">${esc(note)}</span></li>`;
    }
    const chipList = values => `<div class="mantis-chips">${values.map(v => `<span class="mantis-chip">${esc(v)}</span>`).join('')}</div>`;

    function technical(t) {
        if (!t) return '';
        const missing = t.unresolved_relations || [];
        return `<details class="kb-technical"><summary>Technical Metadata</summary>
            <dl class="hd-meta-list">${[['UUID', t.uuid], ['Record name', t.record_name], ['Source cluster', t.cluster]].filter(f => f[1]).map(([k, v]) => `<dt>${k}</dt><dd class="hd-mono">${esc(v)}</dd>`).join('')}</dl>
            ${missing.length ? `<p class="hd-muted">Unresolved relationship targets</p><p class="hd-mono kb-ids">${missing.map(m => esc([m.uuid, m.relation, ...m.tags || []].join(' · '))).join('<br>')}</p>` : ''}
            ${t.metadata && Object.keys(t.metadata).length ? `<pre class="hd-mono kb-raw">${esc(JSON.stringify(t.metadata, null, 2))}</pre>` : ''}</details>`;
    }
    const aliasList = aliases => aliases?.length ? `<div class="mantis-chips">${aliases.map(a => `<button type="button" class="mantis-chip" data-kb-alias="${esc(a)}" title="Search for this alias">${esc(a)}</button>`).join('')}</div>` : '';

    function investigation(record, action) {
        if (action === 'articles') {
            const input = $('ca-search');
            if (input) input.value = record.name;
            document.querySelector('[data-tab="cti"]')?.click();
            window.ctiSetView?.('articles');
        } else if (action === 'repository') {
            document.querySelector('[data-tab="malware-db"]')?.click();
            window.MalwareDB?.findFamily(record.name);
        } else if (action === 'queries') {
            document.querySelector('.nav-item[data-tab="c2-hunting-catalog"]')?.click();
            window.openC2HuntingCatalog?.(record.name);
        } else if (action === 'case' && record.may_share_evidence) {
            const { evidenceItem, addToCase } = window.CaseTools;
            const identity = { entity_key: record.key, entity: record.name, source_label: record.source_label };
            const items = record.references.map(ref => evidenceItem({
                title: ref.title, source: record.evidence_source, url: ref.url, record_id: `${record.key}:${ref.url}`,
                snapshot: { ...identity, attribution: record.attribution, classification: record.classification, ...(record.timeline?.length ? { timeline: record.timeline } : {}), verification: 'source reported' },
            }));
            for (const edge of record.related) {
                if (!edge.may_share_evidence) continue;
                items.push(evidenceItem({
                    title: `${edge.subject} / ${edge.relation} / ${edge.object}`, source: edge.evidence_source,
                    record_id: `${record.key}:relation:${edge.asserted_by}:${edge.relation_type}:${edge.subject}:${edge.object}:${edge.tags.join(',')}`,
                    snapshot: { ...identity, ...edge, verification: 'source reported' },
                }));
            }
            if (items.length) addToCase({ title: 'Select intelligence evidence', items: items.slice(0, 50), open: 'evidence',
                notice: 'These items preserve what the source reported. Source assertions remain unverified.' });
        } else if (action === 'diagram' && record.may_share_evidence) {
            const edges = record.related.filter(edge => edge.may_share_evidence).slice(0, 24);
            if (!edges.length) return;
            const dialog = openModal({
                title: 'Select documented relationships',
                body: `<div class="cm-pick dark-scroll">${edges.map((e, i) => `<label class="cm-pick-row"><input type="checkbox" value="${i}" checked><span>${esc(e.subject)} / ${esc(e.relation)} / ${esc(e.object)}<small class="hd-muted"> · ${esc(e.asserting_source)}</small></span></label>`).join('')}</div><p role="status" data-kb-diagram-status></p>`,
                footer: '<button type="button" class="sigma-btn-primary" data-kb-create>Create diagram</button>',
            });
            dialog.querySelector('[data-kb-create]').addEventListener('click', async event => {
                const button = event.currentTarget;
                const status = dialog.querySelector('[data-kb-diagram-status]');
                const selected = [...dialog.querySelectorAll('input:checked')].map(input => edges[Number(input.value)]);
                if (!selected.length) { status.textContent = 'Select a relationship.'; return; }
                const label = value => String(value).replace(/[^\p{L}\p{N} .:_-]/gu, ' ').slice(0, 120);
                const title = `${record.name.slice(0, 150)} documented relationships`;
                const nodes = new Map();
                const code = ['flowchart LR'];
                function node(identity, name) {
                    if (!nodes.has(identity)) {
                        const id = `n${nodes.size}`;
                        nodes.set(identity, id);
                        code.push(`  ${id}["${label(name)}"]`);
                    }
                    return nodes.get(identity);
                }
                for (const e of selected) {
                    const object = e.direction === 'incoming' ? record.key : e.key || e.technique;
                    const from = node(e.asserted_by, e.subject);
                    const to = node(object, e.object);
                    code.push(`  ${from} -->|"${label(e.relation)} · ${label(e.asserting_source)}"| ${to}`);
                }
                button.disabled = true;
                try {
                    const doc = await window.MantisStudio.api.create({ tool_type: 'mermaid', title, payload: {title, code: code.join('\n')} });
                    dialog.mantisClose(true);
                    await window.MantisStudio.openDocumentInStudio(doc.id);
                } catch (error) { status.textContent = failText(error); }
                finally { button.disabled = false; }
            });
        }
    }

    function showDossier(record, body, trail) {
        const modal = openModal({ title: record.name, tag: badge('status', record.source_label), body,
            footer: trail.length ? `<button type="button" class="sigma-btn-secondary" data-kb-back>${icon('chevron_left')} Back to ${esc(trail[trail.length - 1].name)}</button>` : '' });
            modal.classList.add('kb-dossier');
        if (record.source === 'kaspersky') modal.setAttribute('data-ai-withheld', '');
        else if (record.evidence_source) modal.dataset.aiSource = record.evidence_source;
        modal.addEventListener('click', event => {
            const el = event.target.closest('button');
            if (!el) return;
            if (el.dataset.kbAction) {
                modal.mantisClose(true);
                investigation(record, el.dataset.kbAction);
            }
            else if (el.dataset.kbEntity) openEntity(el.dataset.kbEntity, [...trail, { key: record.key, name: record.name }]);
            else if (el.dataset.kbArticle) { modal.mantisClose(true); window.ctiOpenArticle?.(el.dataset.kbArticle); }
            else if ('kbBack' in el.dataset) openEntity(trail[trail.length - 1].key, trail.slice(0, -1));
            else if (el.dataset.kbAlias) {
                modal.mantisClose(true);
                pivot(record.section, el.dataset.kbAlias);
            } else if (/netapi-nav-/.test(el.className)) modal.mantisClose(true);
        });
        return modal;
    }

    async function openEntity(key, trail = [], fallback = null) {
        const request = ++state.dossier;
        try {
            const e = await getJson(`/api/knowledge-entity?key=${encodeURIComponent(key)}`);
            if (request !== state.dossier) return;
            const action = (id, title) => `<button type="button" class="sigma-btn-secondary" data-kb-action="${id}">${title}</button>`;
            const cte = e.approved_cti_intel || {};
            // Approved claims about this record, each with its class and its article. An error is shown, because "none" would be wrong.
            const cteRow = c => `<li><span>${c.relation_type ? `<strong>${esc(c.subject_label)}</strong> ${esc(c.relation_label)} <strong>${esc(c.object_label)}</strong>` : `Named as <strong>${esc(c.raw_name)}</strong>`}</span>
                <span class="hd-muted">${esc(c.claim_label)}${c.disputed ? ', analysts disagree' : ''}${c.activity_date ? `, activity ${esc(c.activity_date)}` : ''}${c.stories > 1 ? `, ${esc(c.stories)} separate stories` : ''}${c.source_available === false ? ', source article no longer stored' : ''}</span>
                <button type="button" class="tgm-more" data-kb-article="${esc(c.article_id)}">${esc(c.article_title || 'Open article')}</button></li>`;
            const cteClaims = [...(cte.relationships || []), ...(cte.entities || [])], cteAliases = (cte.overlays || []).filter(o => o.overlay_type === 'alias');
            const cteHtml = cte.error ? sectionHtml('Approved CTI Intelligence', `<p class="hd-alert warn">${esc(cte.error)}</p>`) : cteClaims.length || cteAliases.length ? sectionHtml('Approved CTI Intelligence', `
                ${cteAliases.length ? `<p class="hd-muted">Local aliases, approved by analysts: ${cteAliases.map(o => esc(o.alias_value)).join(', ')}</p>` : ''}${cteClaims.length ? folded(cteClaims, cteRow, rows) : ''}`) : '';
            const modal = showDossier(e, `${e.description ? sectionHtml('Overview', `<div class="mantis-md">${esc(e.description).replaceAll('\n', '<br>')}</div>`) : ''}${cteHtml}
                <p class="hd-muted">${esc(e.key)}${e.cache_updated_at ? ` · Local cache updated ${esc(formatDate(new Date(e.cache_updated_at * 1000).toISOString()))}` : ''}</p>
                <div class="kb-actions">${action('articles', 'Search CTI Articles')}${e.section === 'malware-tools' ? action('repository', 'Search local samples') + action('queries', 'View reference queries') : ''}
                ${e.may_share_evidence && (e.references.length || e.related.some(r => r.may_share_evidence)) ? action('case', 'Add evidence to case') : ''}
                ${e.may_share_evidence && e.related.some(r => r.may_share_evidence) ? action('diagram', 'Create relationship diagram') : ''}</div>
                <div data-kb-enterprise></div>
                ${sectionHtml('Classification', factList(e.classification))}
                ${sectionHtml('Attribution', factList(e.attribution))}
                ${sectionHtml('Source-reported dates', e.timeline?.length ? rows(e.timeline.map(event => `<li><span class="hd-mono">${esc(event.date)}</span><span>${esc(event.label)}</span></li>`).join('')) : '')}
                ${sectionHtml('Aliases', aliasList(e.aliases))}
                ${['outgoing', 'incoming'].map(direction => {
                    const edges = e.related.filter(edge => edge.direction === direction);
                    return sectionHtml(direction === 'incoming' ? 'Incoming source assertions' : 'Outgoing source assertions', edges.length ? folded(edges, relatedRow, rows) : '');
                }).join('')}
                ${sectionHtml('Same name in other sources', e.same_name.length ? `<p class="hd-muted">These records share the name. They may describe different entities.</p>${folded(e.same_name, relatedRow, rows)}` : '')}
                <div data-kb-activity></div>
                ${sectionHtml('External identifiers', e.external_ids.length ? `<p class="hd-mono">${esc(e.external_ids.join(', '))}</p>` : '')}
                ${sectionHtml('Defensive references (curated)', e.defensive_references?.length ? rows(e.defensive_references.map(ref => `<li><a class="tgm-link" href="${esc(ref.url)}" target="_blank" rel="noopener noreferrer">${esc([ref.source, ref.identifier].filter(Boolean).join(' ') || ref.url)} ${icon('open_in_new')}</a><span class="hd-muted">${esc(ref.source_checked ? 'Citation subject checked' : 'Citation not checked')}${ref.review_status === 'pending_review' ? ' · Profile pending review' : ''}</span></li>`).join('')) : '')}
                ${sectionHtml('References', (e.references.length ? folded(e.references, referenceRow, rows) : '') + (e.omitted_references ? `<p class="hd-muted">${e.omitted_references} source ${e.omitted_references === 1 ? 'reference was' : 'references were'} omitted because the URL was malformed or unsupported.</p>` : ''))}
                ${technical(e.technical)}`, trail);
            window.EnterpriseIntel?.mount(modal.querySelector('[data-kb-enterprise]'), { kind: e.section === 'malware-tools' ? 'malware' : 'actor', name: e.name, aliases: e.aliases });
            if (e.section === 'malware-tools') loadActivity(e, modal);
        } catch (error) {
            if (request !== state.dossier) return;
            if (fallback) return showDossier({ name: fallback.name || 'Record', source_label: fallback.galaxy_label || 'MISP Galaxy', section: fallback.group || 'threat-actor', key },
                `${sectionHtml('Overview', fallback.description ? `<p class="kb-text">${esc(fallback.description)}</p>` : '')}${sectionHtml('Aliases', aliasList(fallback.aliases))}
                 ${sectionHtml('References', (fallback.refs || []).filter(safeUrl).length ? rows(fallback.refs.filter(safeUrl).map(url => referenceRow({ url, title: new URL(url).hostname, domain: new URL(url).hostname })).join('')) : '')}`, []);
            openModal({ title: 'Record not available', body: stateHtml('error', 'The record could not be opened', failText(error)) });
        }
    }

    /** Recent honeypot observations of a malware family, shown only when there are any. */
    async function loadActivity(record, modal) {
        const info = await getJson(`/api/netapi/malware?${new URLSearchParams({ name: record.name, aliases: record.aliases.slice(0, 10).join(',') })}`).catch(() => null);
        if (!info?.matched || !info.unique_ips || !modal.isConnected) return;
        const chips = (values, cls, attr) => (values || []).map(v => `<button type="button" class="mantis-chip ${cls}" data-${attr}="${esc(v)}">${esc(v)}</button>`).join('');
        modal.querySelector('[data-kb-activity]').innerHTML = sectionHtml('NetAPI honeypot observations', `<p>${Number(info.unique_ips).toLocaleString()} addresses matched a source label. ${Number(info.active_48h_ips || 0).toLocaleString()} were active in the latest 48-hour window.</p>
            <dl class="hd-meta-list">${[['Matched labels', esc((info.matched_labels || []).join(', '))], ['Observed', esc([info.first_seen, info.last_seen].filter(Boolean).join(' to '))],
                ['CVEs', chips(info.cves, 'netapi-nav-cve', 'cve')], ['Addresses', chips((info.sample_ips || []).slice(0, 5), 'netapi-nav-ip', 'ip')], ['Techniques', esc((info.mitre || []).join(', '))]].filter(f => f[1]).map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('')}</dl>
            <p class="hd-muted">${esc([info.context_note, info.attribution].filter(Boolean).join(' '))}</p>`);
    }

    const names = list => (Array.isArray(list) ? list : []).map(v => (v && typeof v === 'object' ? v.name || v.code || v.id : v)).filter(Boolean).map(String);
    const snapshotNote = data => {
        const s = data?._snapshot;
        return s ? [s.mode === 'stale' ? 'Stale snapshot' : s.mode === 'cache' ? 'Cached snapshot' : 'Provider response',
            s.snapshot_at ? formatDate(s.snapshot_at) : '', s.message].filter(Boolean).join(' · ') : '';
    };
    const tipReports = entries => (Array.isArray(entries) ? entries : []).flatMap(entry => {
        if (typeof entry === 'string') return entry.trim() ? [{ title: entry }] : [];
        if (!entry || typeof entry !== 'object') return [];
        const title = [entry.title, entry.name, entry.id].find(value => typeof value === 'string' && value.trim());
        const url = typeof entry.url === 'string' ? safeUrl(entry.url) : '';
        return title || url ? [{ title: title || url, url, date: entry.publishedAt || entry.updatedAt }] : [];
    });
    async function openKaspersky(record) {
        const request = ++state.dossier;
        const path = `/api/ktip/actors/${encodeURIComponent(record.key.split(':').slice(1).join(':'))}`;
        const loading = openModal({ title: record.name, tag: badge('status', record.source_label), body: stateHtml('loading', 'Loading the Kaspersky profile') });
        loading.setAttribute('data-ai-withheld', '');
        try {
            const [p, s] = await Promise.all([getJson(path, tipHeaders()), getJson(`${path}/samples`, tipHeaders()).catch(() => null)]);
            if (!loading.isConnected || request !== state.dossier) return;
            const facts = pairs => factList(pairs.filter(([, v]) => v.length).map(([label, values]) => ({ label, values })));
            const samples = Array.isArray(s?.items) ? s.items.filter(item => item && typeof item === 'object') : [];
            const reports = tipReports(p.reports);
            const technique = t => `<li>${/^T\d/.test(t.techniqueId || '') ? `<a class="tgm-link" href="https://attack.mitre.org/techniques/${esc(t.techniqueId.replace('.', '/'))}/" target="_blank" rel="noopener noreferrer">${esc(t.techniqueId)} ${icon('open_in_new')}</a>` : `<span>${esc(t.techniqueId || t.tacticId || '')}</span>`}<span class="hd-muted"><span class="mantis-md">${markdown(t.details || '')}</span></span></li>`;
            showDossier({ ...record, name: p.name || record.name }, `${sectionHtml('Overview', p.description || p.overview ? `<div class="mantis-md">${markdown(String(p.overview || p.description).replace(/^\s*#+\s*overview\s*\n/i, ''))}</div>` : '')}
                ${snapshotNote(p) ? `<p class="hd-muted">${esc(snapshotNote(p))}</p>` : ''}
                ${sectionHtml('Classification', facts([['Targeted sectors', p.display?.sectors || names(p.industries)], ['Regions', p.display?.regions || names(p.geo?.regions)], ['Active in', p.display?.active_in || names(p.geo?.countries)], ['Updated', [formatDate(p.updatedAt || p.createdAt)].filter(Boolean)]]))}
                ${sectionHtml('Aliases', aliasList(names(p.aliases)))}
                ${sectionHtml('Techniques', p.ttps?.length ? folded(p.ttps, technique, rows) : '')}
                ${sectionHtml('Vulnerabilities', names(p.cves).length ? chipList(names(p.cves)) : '')}
                ${sectionHtml('Software', names(p.softwares).length ? chipList(names(p.softwares)) : '')}
                ${sectionHtml('Kaspersky reports', reports.length ? folded(reports, report => `<li>${report.url ? `<a href="${esc(report.url)}" target="_blank" rel="noopener noreferrer">${esc(report.title)}</a>` : `<span>${esc(report.title)}</span>`}${report.date ? `<small>${esc(formatDate(report.date))}</small>` : ''}</li>`, rows) : '')}
                ${sectionHtml('Related samples', (snapshotNote(s) ? `<p class="hd-muted">${esc(snapshotNote(s))}</p>` : '') + (samples.length ? folded(samples, x => `<li><span class="hd-mono">${esc(x.md5)}</span><span class="hd-muted">${esc([x.similarity != null ? `${x.similarity}% similar` : '', x.lastSeen ? `last seen ${formatDate(x.lastSeen)}` : ''].filter(Boolean).join(', '))}</span></li>`, rows) : `<p class="hd-muted">${Array.isArray(s?.items) ? 'No related samples in this response.' : 'Related sample information is unavailable.'}</p>`))}
                <details class="kb-technical"><summary>Technical Metadata</summary><dl class="hd-meta-list"><dt>Actor ID</dt><dd class="hd-mono">${esc(p.id || record.key.split(':').slice(1).join(':'))}</dd></dl></details>`, []);
        } catch (error) {
            if (loading.isConnected) loading.querySelector('.mantis-modal-body').innerHTML = stateHtml('error', 'The profile could not be loaded', failText(error));
        }
    }

    /** Shows a section with a search term, from anywhere in MANTIS. */
    function pivot(section, query) {
        document.querySelector(`.nav-item[data-nav-entry="${section}"]`)?.click();
        open(section, '', query);
    }

    function openCard(el) {
        const record = state.results[Number(el.dataset.kbCard)];
        if (record) (record.source === 'kaspersky' ? openKaspersky : openEntity)(record.source === 'kaspersky' ? record : record.key);
    }
    $('galaxy-pane')?.addEventListener('click', event => {
        const cardEl = event.target.closest('[data-kb-card]');
        if (cardEl) return openCard(cardEl);
        const el = event.target.closest('button');
        if (!el) return;
        if ('kbSource' in el.dataset) {
            // Other filters may not exist in the new source.
            state.filters = { source: el.dataset.kbSource };
            load(1);
        } else if (el.dataset.kb === 'reset') { state.filters = {}; $('galaxy-search').value = ''; load(1); }
        else if (el.dataset.kb === 'retry') load(state.page);
        else if (el.dataset.kb === 'keys') window.openSettingsSection?.('api');
    });
    $('galaxy-pane')?.addEventListener('keydown', event => {
        if (!['Enter', ' '].includes(event.key) || !event.target.matches('[data-kb-card]')) return;
        event.preventDefault();
        openCard(event.target);
    });
    document.addEventListener('click', event => {
        const button = event.target.closest('button[data-ioc-galaxy-record]');
        if (!button) return;
        const record = JSON.parse(decodeURIComponent(button.dataset.iocGalaxyRecord));
        openEntity(`${record.category}:${record.uuid || record.name}`, [], record);
    });

    window.openKnowledgeBaseSearch = pivot;
    window.KnowledgeBase = { open, pivot, openEntity, refresh: () => { if ($('galaxy-pane')?.getClientRects().length) load(state.page); } };
})();

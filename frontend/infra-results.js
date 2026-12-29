/**
 * Result view of Infra Search: identity of the seed and the tabs Overview, Infrastructure, Relationships, Search Details and Sources. infra-intel.js draws the typed intelligence.
 * It shows the contract infra-search/2 (docs/planning/infra-search-revamp/RESULT-CONTRACT.md) and results of older versions.
 * Everything here is already loaded. Tabs, categories, filters, pages, details, copies and exports send no request.
 */
(() => {
    'use strict';

    const M = window.MantisUtils, O = window.IocObservations, { rows, table, copyBtn } = window.IocVirusTotal.ui;
    const { escapeHtml: esc, defangIoc, mayExport, aiWithheld, safeUrl, badge, icon } = M;
    const list = value => Array.isArray(value) ? value.filter(v => v !== null && v !== undefined) : [];
    const uniq = values => [...new Set(values)];
    const plural = (n, one, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
    const words = value => String(value ?? '').replaceAll('_', ' ');
    const sentence = value => { const text = words(value); return (text.charAt(0).toUpperCase() + text.slice(1)).replace(/\bdns\b/gi, 'DNS'); };

    // ---- Labels ----
    const PROVIDERS = { virustotal: 'VirusTotal', silentpush: 'Silent Push', driftnet: 'Driftnet', shodan: 'Shodan', censys: 'Censys', fofa: 'FOFA', zoomeye: 'ZoomEye', validin: 'Validin', etugen: 'Etugen', urlscan: 'URLScan.io',
        greynoise: 'GreyNoise', ripe: 'RIPEstat', crtsh: 'crt.sh', netlas: 'Netlas', netapi: 'NetAPI', seed_enrichment: 'Seed lookup' };
    const provider = name => !name ? 'Unknown source' : Object.hasOwn(PROVIDERS, name) ? PROVIDERS[name] : String(name);
    const names = item => uniq(list(item.providers).length ? list(item.providers) : [item.provider]).map(provider);
    const KINDS = { certificate_sha256: 'Certificate SHA-256', certificate_subject: 'Certificate subject', certificate_issuer: 'Certificate issuer', jarm: 'JARM', ja3s: 'JA3S', ja4: 'JA4', ja4x: 'JA4X', ja4t: 'JA4T', http_title: 'Page title', http_server: 'Web server',
        http_body_hash: 'Page hash', http_headers_hash: 'Header hash', favicon_hash: 'Favicon hash', favicon_md5: 'Favicon hash', favicon_sha256: 'Favicon hash', banner: 'Banner', asn: 'ASN', port: 'Port', registrar: 'Registrar', nameserver: 'Name server', ip: 'IP address', domain: 'Domain' };
    const kindName = kind => Object.hasOwn(KINDS, kind) ? KINDS[kind] : sentence(kind || 'value');
    const HOST = /^(ip|domain|hostname|san_domain|reverse_dns|nameserver|correlated_host)$/;
    const CATEGORIES = ['Certificate and TLS', 'Web', 'Network', 'Other'];
    const category = item => /^(cert|ja|san_)/.test(item.kind) ? CATEGORIES[0] : /^(http|favicon)/.test(item.kind) ? CATEGORIES[1] : /^(asn|port|registrar|nameserver|banner|ip|domain)/.test(item.kind) ? CATEGORIES[2] : CATEGORIES[3];
    /** Older results have no role. The kind of the value then decides, never its old weight. */
    const role = item => item.role || (/^(ip|domain|hostname|san_domain|reverse_dns)$/.test(item.kind) ? 'host' : /^(certificate_(sha256|subject)|ja|http_(title|body|headers)|favicon|banner)/.test(item.kind) ? 'technical' : 'context');
    const RELATIONSHIPS = { same_technical_value: ['Same technical value', 'low'], same_context_only: ['Only general values', 'neutral'], search_result_only: ['Search result only', 'neutral'], seed_association: ['Named in the seed lookup', 'neutral'] };
    const relation = item => Object.hasOwn(RELATIONSHIPS, item.relationship) ? RELATIONSHIPS[item.relationship] : ['Not classified', 'neutral'];
    const CLASSES = { directly_observed: 'Seen in a provider scan', provider_reported: 'Reported by a provider', inferred: 'Inferred from the search', unverified: 'Unverified' };
    const classed = item => Object.hasOwn(CLASSES, item.classification) ? CLASSES[item.classification] : 'Unverified';
    const VERIFIED = { value_in_record: 'Value is in the record', value_not_in_record: 'Value is not in the record' };
    const verified = item => Object.hasOwn(VERIFIED, item.verification_status) ? VERIFIED[item.verification_status] : 'Not verified';
    const SHARED = { confirmed_shared: 'Shared service', possibly_shared: 'Possibly shared' };
    const SHARED_KINDS = { public_dns_resolver: 'Public DNS resolver', shared_platform: 'Shared platform or content network', certificate_authority: 'Certificate authority', security_service: 'Security service', content_network: 'Content network', common_business_service: 'Common business service' };
    const sharedOf = item => Object.hasOwn(SHARED, item?.shared?.status) ? SHARED[item.shared.status] : '';
    const sharedBadge = item => sharedOf(item) ? badge('medium', sharedOf(item), item.shared.basis) : '';
    // [label, tone, was the source asked, did it answer]
    const STATES = { complete: ['Answered', 'valid', true, true], partial: ['Partial response', 'medium', true, true], no_records: ['No records', 'neutral', true, true], error: ['Provider failure', 'critical', true, false], restricted: ['Subscription limit', 'medium', true, false],
        quota_exhausted: ['Quota exhausted', 'medium', true, false], rate_limited: ['Rate limited', 'medium', true, false], access_denied: ['Access denied', 'medium', true, false], invalid_credentials: ['Invalid credentials', 'critical', true, false], configuration_required: ['Configuration required', 'medium', true, false],
        not_configured: ['Not configured', 'neutral', false, false], not_applicable: ['Not applicable', 'neutral', false, false], unsupported: ['Unsupported', 'neutral', false, false], no_query: ['Not requested', 'neutral', false, false], planned: ['Not sent yet', 'neutral', false, false] };
    const MIXED = ['Mixed', 'medium', true, true], SEVERAL = ['Several failures', 'critical', true, false];
    const stateOf = row => Object.hasOwn(STATES, row?.status) ? STATES[row.status] : ['Unknown', 'neutral', false, false];

    // ---- Data rules ----
    const sourcesOf = item => list(item.sources).length ? list(item.sources) : list(item.providers).length ? list(item.providers) : [item.provider];
    /** True when a record must stay out of AI requests. An unknown origin counts as closed. */
    const closed = sources => !sources.length || sources.some(name => !name || ['seed_enrichment', 'ripe', 'crtsh'].includes(name) || aiWithheld(name));
    const mark = sources => closed(sources) ? ' data-ai-withheld' : '';
    /** The server names every source behind a host and its evidence. Each one must allow the export. */
    const exportable = item => list(item.sources).length > 0 && item.sources.every(name => name && mayExport(name));

    // ---- Cells ----
    const muted = text => `<span class="vtr-muted">${esc(text)}</span>`;
    const note = text => `<p class="vtr-note">${esc(text)}</p>`;
    const isAddress = value => /^([\w-]+\.)+[\w-]+(\/\d+)?$/.test(value);
    /** Addresses and names are shown so that nothing turns them into a link. The copy button and Look up keep the real value. */
    const shown = (kind, value) => HOST.test(kind) || isAddress(String(value)) ? defangIoc(value) : String(value ?? '');
    const long = (text, limit = 68) => text.length <= limit ? `<code>${esc(text)}</code>`
        : `<details class="pdr-long infra-long"><summary><code>${esc(text.slice(0, limit - 8))}…</code> <span>Full value</span></summary><code>${esc(text)}</code></details>`;
    const valueCell = (kind, value, limit) => `<div class="infra-value">${long(shown(kind, value), limit)}${copyBtn(value, kindName(kind).replace(/^[A-Z](?=[a-z])/, c => c.toLowerCase()))}</div>`;
    const some = (values, limit = 3) => `${values.slice(0, limit).map(esc).join(', ')}${values.length > limit ? ` <span class="vtr-muted" title="${esc(values.slice(limit).join(', '))}">+${values.length - limit}</span>` : ''}`;
    const when = value => value ? `<span title="${esc(value)}">${esc(O.time(value))}</span>` : '';
    const observed = item => !item.first_seen && !item.last_seen ? muted('Unknown') : `${item.last_seen ? when(item.last_seen) : muted('Last time unknown')}${item.first_seen ? `<small>First ${when(item.first_seen)}</small>` : ''}`;
    const act = (attrs, label, symbol) => `<button type="button" class="sgm-icon-btn" ${attrs} title="${esc(label)}" aria-label="${esc(label)}">${icon(symbol)}</button>`;
    const lookUp = item => ['ip', 'domain'].includes(item.value_type) ? act(`data-infra-pivot="${esc(item.value)}"`, 'Investigate this host. This sends provider requests.', 'travel_explore') : '';
    const head = (title, text, extra = '') => `<div class="infra-head"><div><h4>${esc(title)}</h4>${text ? note(text) : ''}</div>${extra}</div>`;
    const empty = (title, text) => `<div class="infra-empty">${M.stateHtml('empty', title, text)}</div>`;
    const compare = (a, b) => String(a ?? '').localeCompare(String(b ?? ''), undefined, { numeric: true });
    const by = read => (a, b) => compare(read(a), read(b));
    const newest = (a, b) => compare(b.last_seen, a.last_seen);

    let view = null, serial = 0;
    const gridId = name => `infra-${name}-${serial}`;
    const limitTexts = codes => uniq(list(codes)).map(code => view.texts[code]).filter(Boolean);
    const limitList = codes => { const found = limitTexts(codes); return found.length ? `<div><h5 class="shx-head">Limitations</h5><ul class="infra-list">${found.map(text => `<li>${esc(text)}</li>`).join('')}</ul></div>` : ''; };
    const detail = (item, parts) => `<div class="infra-detail"${mark(sourcesOf(item))}>${parts.filter(Boolean).join('')}</div>`;

    /** Published context of a host from AOF Intelligence. */
    const intel = item => list(item.offensive_ai_intel).flatMap(record => {
        const a = record.aggregated || {};
        return [{ frameworks: list(a.frameworks), sources: list(a.sources).map(s => s.name || s.id), country: a.country || '', evidence: list(record.evidence_classifications), asn: a.asn || '', services: list(a.services), curated: list(record.curated_incidents).length > 0, published: a.feed_published_at || '' }];
    });
    const publishedHtml = item => {
        const found = intel(item);
        return found.length ? `<div><h5 class="shx-head">Published context, AOF Intelligence</h5>${found.map(row => rows([['Frameworks', row.frameworks.join(', ')], ['Published by', row.sources.join(', ')], ['Country', row.country], ['ASN', row.asn], ['Evidence', row.evidence.map(words).join(', ')],
            ['Curated incident', row.curated ? 'Yes' : ''], ['Published', row.published]])).join('')}</div>` : '';
    };
    const originsHtml = item => {
        const origins = list(item.provenance), total = Number(item.provenance_total) || origins.length;
        if (!origins.length) return '';
        return `<div><h5 class="shx-head">Origins</h5>${table(['Source', 'About', 'Field', 'First seen', 'Last seen', 'Records'], origins.map(o => `<tr><td>${esc(provider(o.provider))}</td><td>${o.subject ? `<code>${esc(shown('', o.subject))}</code>` : muted('Unknown')}</td>
            <td><code>${esc(o.field || 'Unknown')}</code>${o.relation ? `<small>${esc(sentence(o.relation))}</small>` : ''}</td><td>${when(o.first_seen) || muted('Unknown')}</td><td>${when(o.last_seen) || muted('Unknown')}</td><td>${esc(o.records ?? 'Unknown')}</td></tr>`).join(''))}
            ${total > origins.length ? note(`${origins.length} of ${total} origins are listed.`) : ''}</div>`;
    };
    const factsHtml = item => rows([['Hash algorithm', item.algorithm || ''], ['Classification', classed(item)], ['Verification', verified(item)], ['Infrastructure', sharedOf(item) ? `${sharedOf(item)}. ${item.shared.basis || ''}` : 'Unknown']]);

    // ---- Result ----
    function read(data, run) {
        const ranked = list(data.features?.ranked), all = list(data.candidates), hosts = list(data.associated_hosts), coverage = list(data.coverage);
        // Older versions listed hosts from the seed lookup as candidates.
        const named = all.filter(c => c.relationship === 'seed_association');
        // Results without a list of hosts have them only among the observations.
        if (!Array.isArray(data.associated_hosts)) named.push(...ranked.filter(i => role(i) === 'host' && i.value !== data.seed && !named.some(c => c.value === i.value)).map(i => ({ ...i, value_type: i.kind === 'ip' ? 'ip' : 'domain' })));
        return { data, run, texts: data.limitation_texts || {}, coverage, technical: ranked.filter(i => role(i) === 'technical'), context: ranked.filter(i => role(i) === 'context'), hosts: [...hosts, ...named], candidates: all.filter(c => !named.includes(c)),
            intelligence: list(data.intelligence?.items).filter(i => i && i.category), omitted: Number(data.intelligence?.omitted) || 0, queries: list(data.queries), leads: [...list(data.c2_matches).map(m => ({ name: m.family, about: m.category, evidence: [{ kind: m.matched_by, value: m.matched_value }], text: m.description, limitations: m.limitations, queries: list(m.recommended_queries), origin: 'C2 Hunting Catalog' })),
                ...list(data.signature_matches).map(m => ({ name: m.name, about: m.category, evidence: list(m.matched_evidence), text: m.description, limitations: m.limitations, queries: [], origin: 'Signature pack' }))],
            legacy: run && !data.contract || Boolean(data.legacy_notice) || all.some(c => c.score !== undefined && c.score !== null) };
    }
    // ---- Sources: one entry for each provider, however many steps it took part in ----
    const UNASKED = ['planned', 'not_configured', 'no_query', 'not_applicable', 'unsupported'];
    /** The state of a provider over its steps. Different outcomes stay visible as "Mixed", they never become a success. */
    function aggregate(steps) {
        const asked = steps.filter(row => stateOf(row)[2]), kinds = uniq(asked.map(row => row.status));
        if (!asked.length) return stateOf([...steps].sort((a, b) => UNASKED.indexOf(a.status) - UNASKED.indexOf(b.status))[0]);
        if (kinds.length === 1) return stateOf(asked[0]);
        if (asked.every(row => stateOf(row)[3])) return kinds.includes('partial') ? STATES.partial : STATES.complete;
        return asked.some(row => stateOf(row)[3]) ? MIXED : SEVERAL;
    }
    const providersOf = coverage => uniq(coverage.map(row => row.provider)).map(name => { const steps = coverage.filter(row => row.provider === name).sort((a, b) => compare(b.phase, a.phase)); return { name, steps, state: aggregate(steps), updated: steps.map(row => row.collected_at).filter(Boolean).sort().at(-1) || null }; });
    /** Every provider is in exactly one group, so the groups add up to the number of sources. */
    const groupOf = source => !source.state[2] ? 'idle' : !source.state[3] ? 'failed' : source.state === MIXED || source.state === STATES.partial ? 'partly' : 'full';
    const tally = () => { const out = { full: 0, partly: 0, failed: 0, idle: 0 }; view.sources.forEach(source => { out[groupOf(source)] += 1; }); return { ...out, asked: out.full + out.partly + out.failed, all: view.sources.length }; };
    const logo = name => window.MantisProviderLogo?.(provider(name)) || '';
    const providerCell = name => `<span class="infra-provider">${logo(name)}<strong>${esc(provider(name))}</strong></span>`;

    const phase = name => view.coverage.filter(row => row.phase === name);
    const unanswered = name => { const asked = phase(name).filter(row => stateOf(row)[2]); return asked.length > 0 && !asked.some(row => stateOf(row)[3]); };
    /** Why there is no number of related hosts, or an empty text when there is one. */
    const notSearched = () => !view.run ? 'Not searched yet' : view.candidates.length || !view.coverage.length ? '' : unanswered('expansion') ? 'Not available, no engine answered' : phase('expansion').some(row => stateOf(row)[2]) ? '' : 'No engine was asked';
    const noObservations = () => unanswered('seed') ? 'Not available, no source answered' : '';
    const count = name => view.candidates.filter(c => c.relationship === name).length;
    const requestTotal = () => { const r = view.data.requests; return r ? [view.before, r.seed_max, r.expansion_max].reduce((sum, n) => sum + (Number(n) || 0), 0) : null; };

    // ---- Requests: what was counted, never a guess ----
    const actual = () => [view.earlier, view.data.requests?.actual].filter(Boolean);
    const sentTotal = name => { const parts = actual().map(a => a[name]); return parts.length && parts.every(n => typeof n === 'number') ? parts.reduce((a, b) => a + b, 0) : null; };
    const notMeasured = () => uniq(actual().flatMap(a => list(a.not_measured))).map(provider);

    // ---- Saved investigations ----
    const stored = () => view.data.persistence || null;
    const saveButton = () => { const p = stored(); return p?.id ? `<button type="button" class="sigma-btn-secondary hd-small" data-infra-save>${icon(p.saved_at ? 'edit' : 'save')} ${p.saved_at ? 'Edit Title and Notes' : 'Save Investigation'}</button>` : ''; };
    /** A number of a saved result says how many records are missing in it, so that a zero is no finding. */
    const notSaved = name => { const n = stored()?.restored ? Number(stored().withheld?.[name]) || 0 : 0; return n ? `, ${n.toLocaleString()} not saved` : ''; };
    const savedLine = () => { const p = stored(); return p?.saved_at ? `<div class="infra-saved"><strong>${esc(p.title)}</strong>${badge('valid', 'Saved')}${p.notes ? `<p>${esc(p.notes)}</p>` : ''}</div>` : ''; };
    /** Evidence is built on the server from the saved investigation, so only records that it holds can be added. */
    const caseAction = (item, from) => !stored()?.id ? ''
        : item.permissions?.case ? `<div><button type="button" class="sigma-btn-secondary hd-small" data-infra-case="${from}" data-kind="${esc(item.kind || '')}" data-value="${esc(item.value)}">${icon('add')} Add to Case</button></div>`
            : note('Not available for cases. The terms of at least one source do not clearly allow to keep this record.');

    function coverageFact() {
        const n = tally();
        return n.asked ? { html: `${n.full} of ${n.asked} answered fully${n.partly ? `<small>${n.partly} only in part</small>` : ''}${n.failed ? `<small>${n.failed} without an answer</small>` : ''}` } : view.coverage.length ? 'No source was asked' : 'Not recorded';
    }
    const statedBy = (value, sources, html = esc) => `<span${mark(sources)}>${html(value)}<small>${some(uniq(sources).map(provider), 2)}</small></span>`;
    /** Who and what the seed is. Different statements of the sources are named here and listed under Network & Ownership. */
    function identity() {
        const { data, context } = view, seed = data.seed_overview || {}, asns = context.filter(i => i.kind === 'asn'), places = intel_.country(view.intelligence), isNet = ['ip', 'cidr', 'asn'].includes(seed.type);
        const spellings = new Map(); list(seed.organizations).forEach(n => { const key = intel_.spelled(n.name), known = spellings.get(key); known ? known.sources.push(...list(n.sources)) : spellings.set(key, { name: n.name, sources: [...list(n.sources)] }); });
        const networks = [...spellings.values()].sort((a, b) => b.sources.length - a.sources.length), differ = n => n > 0 ? `<button type="button" class="infra-link" data-infra-tab="observations" data-infra-part="network">${plural(n, 'other statement')}</button>` : '';
        const type = { ip: 'IP address', domain: 'Domain', cidr: 'CIDR', asn: 'ASN', keyword: 'Text or query' }[seed.type] || '';
        const facts = rows([
            ...(isNet && 'organizations' in seed ? [['Network operator', { html: networks.length ? statedBy(networks[0].name, networks[0].sources) + differ(networks.length - 1) : muted('Unknown') }]] : []),
            ['ASN', asns.length ? { html: `<span${mark(asns.flatMap(sourcesOf))}>${some(asns.map(i => i.value), 2)}<small>${some(uniq(asns.flatMap(names)), 2)}</small></span>` } : isNet ? { html: muted('Unknown') } : ''],
            ['Reported location', places.length ? { html: statedBy(places[0].name, places[0].sources, M.country) + differ(places.length - 1) } : isNet ? { html: muted('Unknown') } : ''],
            ['Last observed', { html: seed.last_seen ? when(seed.last_seen) : muted('Unknown') }],
            ['Investigated', view.at ? { html: when(view.at) } : ''],
            ['Sources', coverageFact()],
        ]);
        return `<section class="infra-seed" aria-label="Investigated indicator"><div class="infra-seed-title"><code>${esc(shown('', view.seed))}</code>${copyBtn(view.seed, 'seed')}${type ? badge('neutral', type) : ''}${sharedBadge(seed)}${saveButton()}</div>${savedLine()}${facts}</section>`;
    }

    const NOTICES = {
        restricted: ['lock', 'Every source that was asked refused the request.', 'The Sources tab has the reasons. This says nothing about the seed.'],
        failed: ['error', 'No source answered.', 'The Sources tab has the reasons. This says nothing about the seed.'],
        empty: ['info', 'The sources answered and had no records.', 'This does not show that the seed is harmless.'],
    };
    /** Only what changes how the whole result must be read stands out. Ordinary limits share one line, with the details behind it. */
    function notices() {
        const { data, legacy } = view, shared = data.seed_overview?.shared || {}, loud = [], quiet = [], hidden = (Number(data.withheld_candidates) || 0) + (Number(data.withheld_associated_hosts) || 0);
        if (Object.hasOwn(SHARED, shared.status)) loud.push(['hub', shared.status === 'confirmed_shared' ? 'The seed is a shared service.' : 'The seed is possibly a shared service.', `${shared.basis || 'No reason was given'}. Hosts and values seen here can belong to unrelated parties.`]);
        if (Object.hasOwn(NOTICES, data.status)) loud.push(NOTICES[data.status]);
        if (legacy) loud.push(['history', 'This result is from an older version.', data.legacy_notice || 'Its scores had no evidence behind them. They are no sign of affiliation.']);
        const p = data.persistence, missing = p ? Object.entries(p.withheld || {}).reduce((sum, [kind, n]) => sum + (kind === 'queries' && !p.restored ? 0 : Number(n) || 0), 0) : 0; // a search text is no record
        if (p?.restored) loud.push(['info', `Saved result of ${O.time(p.searched_at)}.`, 'MANTIS sent no request to open it. Things can have changed since then. Leads from local lists are not saved.']);
        const open = view.sources.filter(source => ['partly', 'failed'].includes(groupOf(source)));
        if (data.status === 'partial' || open.length && !['restricted', 'failed'].includes(data.status)) quiet.push([open.length ? `${plural(open.length, 'source')} incomplete` : 'Incomplete answers', { html: `${open.map(source => `<strong>${esc(provider(source.name))}</strong>: ${esc(stepsText(source))}`).join('. ')}${open.length ? '. ' : ''}Missing information is not a negative result. <button type="button" class="infra-link" data-infra-tab="sources">Open Sources</button>` }]);
        if (missing) quiet.push([p.restored ? `${plural(missing, 'record')} not in this saved result` : `${plural(missing, 'record')} cannot be saved`, 'The terms of at least one of their sources do not clearly allow to save them. Only their number is kept.']);
        if (hidden) quiet.push([`${plural(hidden, 'host is', 'hosts are')} withheld`, 'The terms of at least one of their sources do not clearly allow sharing.']);
        return `${loud.map(([symbol, title, text]) => `<div class="infra-notice${symbol === 'info' ? '' : ' is-warning'}">${icon(symbol)}<p><strong>${esc(title)}</strong> ${esc(text)}</p></div>`).join('')}
            ${quiet.length ? `<details class="infra-status"><summary>${icon('info')}<span>${quiet.map(([title]) => esc(title)).join('<i aria-hidden="true"></i>')}</span></summary><dl>${quiet.map(([title, text]) => `<div><dt>${esc(title)}</dt><dd>${text.html || esc(text)}</dd></div>`).join('')}</dl></details>` : ''}`;
    }
    const stepName = row => row.phase === 'seed' ? 'Seed lookup' : 'Related hosts';
    const stepsText = source => source.steps.map(row => `${stepName(row)}: ${stateOf(row)[0].toLowerCase()}`).join(', ');

    // ---- Observations ----
    const observationRow = short => (i, toggle) => `<tr${mark(sourcesOf(i))}><td class="infra-kind">${toggle}<strong>${esc(kindName(i.kind))}</strong>${i.algorithm ? `<small>${esc(i.algorithm)}</small>` : short ? '' : `<small>${category(i)}</small>`}</td><td>${valueCell(i.kind, i.value)}${sharedBadge(i)}</td><td>${classed(i)}<small>${some(names(i))}</small></td><td>${observed(i)}</td></tr>`;
    const observationHeads = ['Observation', 'Value', 'Evidence', 'Last seen'];
    const observationGrid = (name, items, many) => O.grid(gridId(name), items, { always: true, sizes: [10, 25, 50, 100], heads: observationHeads, row: observationRow(false), many,
        text: i => [kindName(i.kind), i.algorithm, category(i), i.value, shown(i.kind, i.value), classed(i), ...names(i)].join(' '),
        filters: [{ key: 'category', label: 'Categories', of: category }, { key: 'source', label: 'Sources', of: names }, { key: 'evidence', label: 'Evidence types', of: classed }],
        sort: { category: ['Sort by category', (a, b) => CATEGORIES.indexOf(category(a)) - CATEGORIES.indexOf(category(b)) || compare(kindName(a.kind), kindName(b.kind)) || compare(a.value, b.value)], seen: ['Sort by last seen', newest], value: ['Sort by value', by(i => i.value)] },
        detail: i => detail(i, [factsHtml(i), originsHtml(i), limitList(i.limitations), caseAction(i, 'observations')]) });
    function observations() {
        const { technical, context, hosts, data } = view, omitted = Number(data.features?.omitted) || 0;
        const hostGrid = O.grid(gridId('hosts'), hosts, { always: true, sizes: [10, 25, 50, 100], many: 'hosts', heads: ['Host', 'Evidence', 'Named by', 'Last seen', ''],
            row: (h, toggle) => `<tr${mark(sourcesOf(h))}><td class="infra-kind">${toggle}${valueCell(h.value_type, h.value)}<small>${esc(kindName(h.value_type))}</small>${sharedBadge(h)}${publication(h)}</td><td>${classed(h)}<small>${esc(uniq(list(h.provenance).map(o => o.relation && sentence(o.relation)).filter(Boolean)).join(', '))}</small></td><td>${some(names(h))}</td><td>${observed(h)}</td><td>${lookUp(h)}</td></tr>`,
            text: h => [h.value, shown('ip', h.value), classed(h), ...names(h)].join(' '),
            filters: [{ key: 'type', label: 'Host types', of: h => kindName(h.value_type) }, { key: 'source', label: 'Sources', of: names }, { key: 'shared', label: 'Infrastructure types', of: h => sharedOf(h) || 'Unknown' }],
            sort: { value: ['Sort by host', by(h => h.value)], seen: ['Sort by last seen', newest] },
            detail: h => detail(h, [factsHtml(h), legacyHtml(h), originsHtml(h), publishedHtml(h), limitList(h.limitations), caseAction(h, 'associated_hosts')]) });
        const contextHtml = context.length ? `<details class="vtr-more" id="infra-context"${technical.length ? '' : ' open'}><summary>General context <span>${plural(context.length, 'value')} that many unrelated systems share</span></summary><div>${observationGrid('context', context, 'values')}</div></details>` : '';
        const technicalHtml = `${technical.length ? observationGrid('technical', technical, 'observations') : note(noObservations() ? 'No source answered. See Sources for the reasons.' : 'The sources that answered reported no fingerprint, certificate or page value for the seed.')}
            ${omitted ? note(`${plural(omitted, 'more observation is', 'more observations are')} not listed, because a result holds at most 500 of each kind.`) : ''}`;
        const parts = intel_.sections(view.intelligence, data, { fingerprints: technical.length || context.length ? { title: 'Technical Fingerprints', symbol: 'fingerprint', count: technical.length, about: 'Values that sources recorded for the seed. Unrelated hosts can have the same values.', body: technicalHtml + contextHtml } : {} });
        if (hosts.length) parts.push({ id: 'associated', title: 'Seed-associated hosts', symbol: 'hub', count: hosts.length, about: 'Records about the seed name these hosts. That alone is no evidence of a relationship.', actions: exportButtons('hosts'), body: hostGrid });
        if (!parts.length) return noObservations() ? empty('Observations are not available', 'No source answered. See Sources for the reasons.') : empty('No technical observation', 'The sources that answered reported no fingerprint, certificate, service or page value for the seed.');
        if (!parts.some(p => p.id === category_)) category_ = parts[0].id;
        return `<div class="infra-evidence"><div class="infra-cats" role="tablist" aria-orientation="vertical" aria-label="Evidence categories">${parts.map(p => `<button type="button" role="tab" id="infra-cat-${p.id}" data-infra-cat="${p.id}" aria-controls="infra-part-${p.id}" ${chosen(p.id === category_)}>${icon(p.symbol)}<span>${esc(p.title)}</span><small>${p.count.toLocaleString()}</small></button>`).join('')}</div>
            <div class="infra-cat-body">${parts.map(p => `<section id="infra-part-${p.id}" role="tabpanel" aria-labelledby="infra-cat-${p.id}" data-infra-panel="${p.id}"${p.id === category_ ? '' : ' hidden'}>${head(p.title, p.about, p.actions || '')}${p.body}</section>`).join('')}
            ${view.omitted ? note(`${plural(view.omitted, 'more statement is', 'more statements are')} not listed, because a result holds at most 100 of each kind for one source.`) : ''}</div></div>`;
    }
    const chosen = on => `aria-selected="${on}" tabindex="${on ? 0 : -1}"`;
    let category_ = '';
    /** Shows one evidence category. Tables of the others keep their filters and pages. */
    function showCategory(root, id, focus) {
        if (![...root.querySelectorAll('[data-infra-panel]')].some(node => node.dataset.infraPanel === id)) return;
        category_ = id;
        choose(root, '[data-infra-cat]', button => button.dataset.infraCat === id, focus);
        root.querySelectorAll('[data-infra-panel]').forEach(node => { node.hidden = node.dataset.infraPanel !== id; });
    }
    function choose(root, selector, match, focus) {
        root.querySelectorAll(`[role="tab"]${selector}`).forEach(button => { const on = match(button); button.setAttribute('aria-selected', String(on)); button.tabIndex = on ? 0 : -1; if (on && focus) button.focus({ preventScroll: true }); });
    }
    const publication = item => item.published_observation ? badge('neutral', 'Previously published') : item.publication_status === 'no-longer-listed' ? badge('neutral', 'No longer listed') : '';
    const hasScore = item => item.score !== undefined && item.score !== null;
    const legacyHtml = item => hasScore(item) ? note(`Unsupported legacy score ${item.score}. An older version gave this number without evidence. It is no sign of affiliation.`) : '';

    // ---- Relationships ----
    const exportButtons = name => `<div class="infra-actions">${['json', 'csv'].map(format => `<button type="button" class="sigma-btn-secondary hd-small" data-infra-export="${format}" data-infra-list="${name}">${icon('download')} ${format.toUpperCase()}</button>`).join('')}</div>`;
    const compared = e => `<tr><td><strong>${esc(kindName(e.kind))}</strong></td><td>${valueCell(e.kind, e.value ?? '')}</td><td>${e.matched === true ? badge('low', 'In the record') : badge('neutral', 'Not in the record')}${e.field ? `<small><code>${esc(e.field)}</code></small>` : ''}</td>
        <td>${esc(provider(e.provider))}<small>Value from ${esc(uniq(list(e.sources).length ? e.sources : [e.source]).map(provider).join(', '))}</small></td><td>${observed(e)}</td></tr>`;
    /** How the evidence hangs together. A solid line stands for a value in the record of the host, a dashed one for a host that the engine only returned. */
    function graphHtml() {
        const graph = view.data.graph || {}, nodes = new Map(list(graph.nodes).map(n => [n.id, n])), edges = list(graph.edges), LIMIT = 14, W = 960, STEP = 34;
        const lines = edges.filter(e => e.relation === 'value_in_record' && nodes.has(e.source) && nodes.has(e.target));
        if (!lines.length) return '';
        const rank = new Map(); lines.forEach(e => rank.set(e.source, (rank.get(e.source) || 0) + 1));
        const hosts = [...rank].sort((a, b) => b[1] - a[1]).slice(0, LIMIT).map(([id]) => id), signals = uniq(lines.filter(e => hosts.includes(e.source)).map(e => e.target)).slice(0, LIMIT);
        const H = Math.max(hosts.length, signals.length, 2) * STEP + 20, y = (n, total) => (H - (total - 1) * STEP) / 2 + n * STEP, at = new Map([...signals.map((id, n) => [id, [350, y(n, signals.length)]]), ...hosts.map((id, n) => [id, [700, y(n, hosts.length)]])]);
        const label = (value, limit) => { const text = shown('', value); return text.length > limit ? `${text.slice(0, limit - 1)}…` : text; };
        const box = (id, x, width, kind) => { const node = nodes.get(id), [, cy] = at.get(id); return `<g class="infra-node is-${kind}"><title>${esc(`${kind === 'signal' ? `${kindName(node.type)}: ` : ''}${shown('', node.label)}`)}</title><rect x="${x}" y="${cy - 12}" width="${width}" height="24" rx="6"/><text x="${x + 10}" y="${cy + 4}">${esc(kind === 'signal' ? `${kindName(node.type)}: ${label(node.label, 14)}` : label(node.label, 30))}</text></g>`; };
        const origins = id => uniq(edges.filter(e => e.relation === 'seed_observation' && e.target === id).map(e => e.provider)), closedMark = mark(uniq(edges.flatMap(e => e.provider ? [e.provider] : [])));
        const curve = (x1, y1, x2, y2, cls, tip) => `<path class="${cls}" d="M${x1} ${y1} C${(x1 + x2) / 2} ${y1} ${(x1 + x2) / 2} ${y2} ${x2} ${y2}"><title>${esc(tip)}</title></path>`;
        const left = rank.size - hosts.length;
        return `<details class="vtr-more"><summary>Evidence graph <span>${plural(rank.size, 'host')} with a searched value in the record</span></summary><div><figure class="infra-graph"${closedMark}><svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(`The seed, ${plural(signals.length, 'searched value')} and ${plural(hosts.length, 'host')}. The table below holds the same information.`)}">
            ${signals.map(id => curve(190, H / 2, 350, at.get(id)[1], 'is-solid', `Seen on the seed by ${origins(id).map(provider).join(', ') || 'an unknown source'}`)).join('')}
            ${lines.filter(e => at.has(e.source) && at.has(e.target)).map(e => curve(590, at.get(e.target)[1], 700, at.get(e.source)[1], 'is-solid', `${provider(e.provider)}: the record of the host shows the value`)).join('')}
            <g class="infra-node is-seed"><title>${esc(shown('', view.seed))}</title><rect x="10" y="${H / 2 - 14}" width="180" height="28" rx="6"/><text x="20" y="${H / 2 + 5}">${esc(label(view.seed, 21))}</text></g>${signals.map(id => box(id, 350, 240, 'signal')).join('')}${hosts.map(id => box(id, 700, 250, 'host')).join('')}</svg>
            <figcaption><span class="infra-line is-solid"></span> Value is in the record${left > 0 ? `. ${plural(left, 'more host')} in the table` : ''}. A line shows no owner and no affiliation.</figcaption></figure></div></details>`;
    }
    const documented = () => view.hosts.length ? `<p class="infra-line-note">${icon('hub')}<span><strong>${plural(view.hosts.length, 'host is', 'hosts are')} already named in records about the seed.</strong> DNS records, certificates and similar documents name them.</span>${intel_.jump('associated', 'Show Hosts')}</p>` : '';
    /** Which engines the answer rests on. A missing engine is named, so that an empty list is not taken for a negative result. */
    function engineLine() {
        const engines = phase('expansion'), full = engines.filter(row => ['complete', 'no_records'].includes(row.status)), open = engines.filter(row => stateOf(row)[2] && !full.includes(row)), idle = engines.filter(row => !stateOf(row)[2]);
        if (!engines.length || !view.run) return '';
        const parts = [`${full.length} of ${plural(engines.length, 'selected engine')} answered fully`, open.length ? `${open.map(row => `${provider(row.provider)}: ${stateOf(row)[0].toLowerCase()}`).join(', ')}` : '', idle.length ? `Not asked: ${idle.map(row => provider(row.provider)).join(', ')}` : ''].filter(Boolean);
        return `<p class="infra-line-note">${icon('manage_search')}<span>${parts.map(esc).join('. ')}.</span><button type="button" class="infra-link" data-infra-tab="searches">Search Details${icon('chevron_right')}</button></p>`;
    }
    /** What an empty list means. Only complete answers of all engines that were asked allow the plain statement that nothing was found. */
    function relationState() {
        const asked = phase('expansion').filter(row => stateOf(row)[2]), open = asked.filter(row => !stateOf(row)[3] || row.status === 'partial');
        if (!view.run) return ['Not examined yet', 'Search related hosts asks the selected engines for hosts with the same technical values. The button above the result shows the highest number of requests. Until then nothing is known about them.'];
        if (notSaved('candidates')) return ['Related hosts were found but not saved', 'The terms of their sources do not clearly allow to keep them. Search again to see them.'];
        if (!asked.length && view.coverage.length) return ['No engine was asked', 'The seed has no technical value that a selected engine can search for, or the engines have no API key. Relationships were not examined.'];
        if (asked.length && asked.every(row => !stateOf(row)[3])) return ['No engine answered', 'It is unknown whether other hosts have the same values.'];
        if (open.length) return ['No relationships identified from available responses', 'Some selected sources were unavailable or did not complete, so there can be relationships that this result does not show.'];
        return ['No relationships identified', 'Every engine that was asked answered, and none returned another host. This does not show that the seed stands alone.'];
    }
    function relationships() {
        const { candidates } = view;
        if (!candidates.length) return `${empty(...relationState())}${engineLine()}${documented()}${leads()}`;
        const order = Object.keys(RELATIONSHIPS), rank = c => (order.indexOf(c.relationship) + order.length + 1) % (order.length + 1);
        const aof = (key, label, read) => candidates.some(c => intel(c).length) ? [{ key, label, of: c => uniq(intel(c).flatMap(read).filter(Boolean)) }] : [];
        return `${engineLine()}${documented()}<section>${head('Relationship evidence', `${[[count('same_technical_value'), 'with the same technical value'], [count('same_context_only'), 'with only general values in common'], [count('search_result_only'), 'without the searched value in the record']].filter(([n]) => n).map(([n, words_]) => `${plural(n, 'host')} ${words_}`).join(', ') || plural(candidates.length, 'host')}. A shared value proves no common owner, no malicious use and no link to a threat actor.`, exportButtons('relationships'))}
            ${O.grid(gridId('relationships'), candidates, { always: true, many: 'hosts', heads: ['Host', 'Evidence', 'Verification', 'Found by', 'Last seen', ''],
                row: (c, toggle) => `<tr${mark(sourcesOf(c))}><td class="infra-kind">${toggle}${valueCell(c.value_type, c.value)}<small>${esc(kindName(c.value_type))}${c.also_seed_associated ? ', also named in the seed lookup' : ''}</small>${sharedBadge(c)}${publication(c)}</td>
                    <td>${badge(relation(c)[1], relation(c)[0], limitTexts(c.limitations).join(' '))}<small>${esc(uniq(list(c.evidence).filter(e => e.matched === true).map(e => kindName(e.kind))).join(', '))}</small>${hasScore(c) ? `<small>Unsupported legacy score ${esc(c.score)}</small>` : ''}</td>
                    <td>${verified(c)}<small>${classed(c)}</small></td><td>${some(names(c))}</td><td>${observed(c)}</td><td>${lookUp(c)}</td></tr>`,
                text: c => [c.value, shown('ip', c.value), relation(c)[0], verified(c), classed(c), ...names(c), ...list(c.evidence).flatMap(e => [kindName(e.kind), e.value])].join(' '),
                filters: [{ key: 'evidence', label: 'Evidence types', of: c => relation(c)[0] }, { key: 'type', label: 'Host types', of: c => kindName(c.value_type) }, { key: 'source', label: 'Sources', of: names }, { key: 'shared', label: 'Infrastructure types', of: c => sharedOf(c) || 'Unknown' },
                    ...aof('framework', 'Published frameworks', r => r.frameworks), ...aof('published_by', 'Publishers', r => r.sources), ...aof('country', 'Countries', r => [r.country]), ...aof('published_evidence', 'Published evidence', r => r.evidence)],
                sort: { evidence: ['Sort by evidence', (a, b) => rank(a) - rank(b) || compare(a.value, b.value)], seen: ['Sort by last seen', newest], value: ['Sort by host', by(c => c.value)] },
                detail: c => detail(c, [factsHtml(c), legacyHtml(c), list(c.evidence).length ? `<div><h5 class="shx-head">Compared values</h5>${table(['Value', 'Searched for', 'Result', 'Engine', 'Last seen'], c.evidence.map(compared).join(''))}</div>` : '', publishedHtml(c), limitList(c.limitations), caseAction(c, 'candidates')]) })}${graphHtml()}</section>${leads()}`;
    }

    /** Matches with the catalog and with signature packs. The record names no source, so AI requests leave them out. */
    function leads() {
        if (!view.leads.length) return '';
        return `<section id="infra-leads" data-ai-withheld>${head('Unverified leads', 'The catalog or a signature pack lists the same value. Other servers can have it too, so this does not show what the seed runs.')}
            ${O.grid(gridId('leads'), view.leads, { always: true, many: 'leads', heads: ['Also listed for', 'Matching value', 'Listed in', 'Status'], text: l => [l.name, l.about, ...l.evidence.map(e => e.value)].join(' '), sort: { name: ['Sort by name', by(l => l.name)] },
                row: (l, toggle) => `<tr><td class="infra-kind">${toggle}<strong>${esc(l.name || 'Unnamed')}</strong><small>${esc(l.about)}</small></td><td>${l.evidence.map(e => `<small>${esc(kindName(e.kind))}</small>${valueCell(e.kind, e.value ?? '')}`).join('')}</td><td>${esc(l.origin)}</td><td>${badge('neutral', 'Unverified lead')}</td></tr>`,
                detail: l => `<div class="infra-detail">${l.text ? note(l.text) : ''}${l.queries.length ? `<div><h5 class="shx-head">Searches in the catalog</h5>${table(['Engine', 'Search', ''], l.queries.map(q => `<tr><td>${esc(provider(q.engine))}</td><td>${valueCell('query', q.query ?? '', 120)}</td><td>${openLink(q, q.engine)}</td></tr>`).join(''))}</div>` : ''}${limitList(l.limitations)}</div>` })}</section>`;
    }

    // ---- Searches ----
    const openLink = (item, engine) => { const url = safeUrl(item.external_url), label = `Open this search at ${provider(engine)} in a new tab`; return url ? `<a class="sgm-icon-btn infra-open" href="${esc(url)}" target="_blank" rel="noopener noreferrer" title="${esc(label)}" aria-label="${esc(label)}">${icon('open_in_new')}</a>` : ''; };
    const MODES = { compound_search: 'Combined values', passive_search: 'Passive records', fingerprint_pivot: 'One fingerprint', seed_lookup: 'Only the seed', template_search: 'General template', open_dir_host: 'Open directories of the seed', open_dir_search: 'Open directories' };
    const coverageOf = q => phase('expansion').find(row => row.provider === q.provider);
    /** A run sends the first automatic search of an engine. All others are for manual use. */
    const sent = q => q.automatic !== false && view.queries.find(o => o.provider === q.provider && o.automatic !== false) === q;
    const searchState = q => q.compatibility === 'legacy' ? ['Outdated field names', 'neutral'] : !sent(q) ? ['For manual use', 'neutral'] : coverageOf(q) ? stateOf(coverageOf(q)) : view.coverage.length ? ['Engine not selected', 'neutral'] : ['Not recorded', 'neutral'];
    /** Why a selected engine got no search. Older results do not hold the reason, then the listed searches give it. */
    const idleReason = row => row.reason || (view.queries.some(q => q.provider === row.provider && q.compatibility === 'legacy') ? 'legacy_fields' : view.queries.some(q => q.provider === row.provider) ? 'manual_only' : 'no_value');
    const IDLE = { legacy_fields: ['Outdated field names', 'The only search for this seed uses field names of the old Censys search. The present platform does not know them, so MANTIS does not send it.'], manual_only: ['Only for manual use', 'MANTIS has only a general search for this engine and does not send it.'], no_value: ['No suitable value', 'The seed has no technical value that this engine can search for.'] };
    const EXECUTION = { sent: ['Executed', 'low'], cached: ['Answer from the cache', 'neutral'], stopped: ['Stopped before sending', 'medium'], planned: ['Prepared', 'neutral'], idle: ['Not executed', 'neutral'], unknown: ['Not recorded', 'neutral'] };
    /** Whether a request left MANTIS. The outcome at the provider is a separate question. */
    const execution = row => !row ? 'unknown' : row.status === 'planned' ? 'planned' : !stateOf(row)[2] ? 'idle' : row.cached === true ? 'cached' : row.requests && !row.requests.attempted && !stateOf(row)[3] ? 'stopped' : 'sent';
    function searches() {
        const { queries } = view, signalSources = q => list(q?.signals).flatMap(s => list(s.sources).length ? s.sources : [s.source]);
        const engines = phase('expansion'), operations = engines.length ? engines.map(row => ({ row, q: queries.find(q => q.provider === row.provider && sent(q)) || null })) : queries.filter(sent).map(q => ({ row: null, q }));
        const manual = queries.filter(q => !operations.some(o => o.q === q));
        if (!operations.length && !manual.length) return empty('No search', noObservations() ? 'No source answered, so there is no value to search for.' : 'The seed has no technical value to search for. General values such as a port never start a search.');
        const name = o => (o.row || o.q).provider, ran = o => EXECUTION[execution(o.row)], result = o => !o.row ? ['Not recorded', 'neutral'] : o.row.status === 'no_query' ? [IDLE[idleReason(o.row)]?.[0] || IDLE.no_value[0], 'neutral'] : o.row.status === 'planned' ? ['Not sent yet', 'neutral'] : stateOf(o.row);
        const counted = Object.entries(EXECUTION).map(([key, [label]]) => [operations.filter(o => execution(o.row) === key).length, label.toLowerCase()]).filter(([n]) => n).map(([n, label]) => `${n} ${label}`).join(', ');
        const signalTable = q => list(q.signals).length ? table(['Searched value', '', 'Value from'], q.signals.map(s => `<tr><td><strong>${esc(kindName(s.kind))}</strong></td><td>${valueCell(s.kind, s.value ?? '')}</td><td>${some(uniq(list(s.sources).length ? s.sources : [s.source]).map(provider))}</td></tr>`).join('')) : '';
        return `<section>${head('Search Details', `${plural(operations.length, engines.length ? 'engine is' : 'search is', engines.length ? 'engines are' : 'searches are')} selected: ${counted}. MANTIS sends at most one search to each engine, and only when you search for related hosts.`)}
            ${O.grid(gridId('searches'), operations, { always: true, many: 'operations', heads: ['Engine', 'Operation', 'Execution', 'Result', 'Records', 'Requests', 'Last updated'],
                row: (o, toggle) => `<tr${list(o.q?.signals).length ? mark(signalSources(o.q)) : ''}><td class="infra-source">${toggle}${providerCell(name(o))}</td><td>${o.q ? `${esc(MODES[o.q.mode] || sentence(o.q.mode || 'search'))}<small>${esc(uniq(list(o.q.signals).map(s => kindName(s.kind))).join(', '))}</small>` : muted('None prepared')}</td><td>${badge(ran(o)[1], ran(o)[0])}</td><td>${badge(result(o)[1], result(o)[0])}</td>
                    <td>${typeof o.row?.records === 'number' ? `${plural(o.row.records, 'record')} read` : muted(o.row && stateOf(o.row)[2] ? 'Not counted' : '–')}</td><td>${o.row ? requestText(o.row) : muted('Not recorded')}</td><td>${when(o.row?.collected_at) || muted(o.row && stateOf(o.row)[2] ? 'Not recorded' : '–')}</td></tr>`,
                text: o => [provider(name(o)), o.q?.query, ran(o)[0], result(o)[0]].join(' '), filters: [{ key: 'execution', label: 'Executions', of: o => ran(o)[0] }, { key: 'status', label: 'Results', of: o => result(o)[0] }],
                sort: { execution: ['Executed first', (a, b) => Object.keys(EXECUTION).indexOf(execution(a.row)) - Object.keys(EXECUTION).indexOf(execution(b.row)) || compare(provider(name(a)), provider(name(b)))], engine: ['Sort by engine', by(o => provider(name(o)))] },
                detail: o => `<div class="infra-detail"${list(o.q?.signals).length ? mark(signalSources(o.q)) : ''}>${o.q ? `<div><h5 class="shx-head">Search text</h5><div class="infra-query">${valueCell('query', o.q.query ?? '', 160)}${openLink(o.q, o.q.provider)}</div></div>${o.q.notes ? note(o.q.notes) : ''}${signalTable(o.q)}` : ''}${o.row?.status === 'no_query' ? note((IDLE[idleReason(o.row)] || IDLE.no_value)[1]) : o.row && !stateOf(o.row)[3] ? note(o.row.error || REASONS[o.row.status] || '') : ''}
                    ${o.row && stateOf(o.row)[2] ? note('An engine answers with the first page of its results only.') : ''}</div>` })}
            ${manual.length ? `<details class="vtr-more"><summary>Further searches <span>${manual.length} that MANTIS does not send</span></summary><div>${table(['Engine', 'Search', 'Status', ''], manual.map(q => `<tr${list(q.signals).length ? mark(signalSources(q)) : ''}><td class="infra-source">${providerCell(q.provider)}<small>${esc(MODES[q.mode] || sentence(q.mode || 'search'))}</small></td><td>${valueCell('query', q.query ?? '', 100)}${q.notes ? `<small>${esc(q.notes)}</small>` : ''}</td><td>${badge(...searchState(q).slice(0, 2).reverse())}</td><td>${openLink(q, q.provider)}</td></tr>`).join(''))}</div></details>` : ''}</section>`;
    }

    // ---- Sources ----
    const requestText = row => row.status === 'planned' ? 'None yet' : !stateOf(row)[2] ? 'None, not asked' : row.phase === 'seed' && list(view.data.requests?.reused_from_preview).includes(row.provider) ? row.requests_lookup ? `${row.requests_lookup} sent by the lookup` : 'None, answer of the lookup reused' : row.requests?.attempted ? `${row.requests.attempted} sent${[['failed', row.requests.failed], ['repeated', row.requests.retried]].map(([name, n]) => n ? `, ${n} ${name}` : '').join('')}`
        : row.cached === true ? 'None, answer from the cache' : row.requests ? stateOf(row)[3] ? 'None' : 'None, stopped before sending' : 'Not measured';
    const REASONS = { not_configured: 'Add the key in Settings to use this source.', not_applicable: 'The source does not support this type of indicator.', unsupported: 'MANTIS does not ask this source about a seed.', no_query: 'The seed has no technical value that this engine can search for.', planned: 'Asked when you search for related hosts.', no_records: 'The source answered and has nothing on this.',
        restricted: 'Refused by the provider. The subscription does not cover this request.', quota_exhausted: 'The allowance of the account is used up. MANTIS does not try again by itself.', rate_limited: 'Too many requests in a short time. Try again later.', access_denied: 'The account may not make this request.', invalid_credentials: 'The provider did not accept the API key. Check it in Settings.',
        configuration_required: 'The administrator has to complete the setup of this source.', error: 'The request failed. This says nothing about the seed.', partial: 'Some parts are missing.' };
    const cacheText = row => row.from_preview || row.phase === 'seed' && list(view.data.requests?.reused_from_preview).includes(row.provider) ? 'Answer of the lookup' : row.cached === true ? 'From the cache' : row.cached === false ? 'New answer' : 'Not stated';
    const PARTS = { unclear: 'Unclear answer', restricted: 'Subscription limit' };
    const sectionName = s => sentence(s.section);
    /** What is there and what is missing. HTTP 404 of a part stays an open question. */
    function coverageText(c) {
        if (c.status === 'partial') return `${list(c.answered).length ? `Answered: ${list(c.answered).map(sentence).join(', ')}. ` : ''}${list(c.sections).length ? `Missing: ${list(c.sections).map(sectionName).join(', ')}` : REASONS.partial}`;
        if (c.status === 'no_query') return (IDLE[idleReason(c)] || IDLE.no_value)[1];
        return c.records_other ? `${plural(c.records_other, 'other scan')} only loaded something from the seed` : REASONS[c.status] || '';
    }
    const sourceDetail = c => `<div class="infra-detail"${mark([c.provider])}>${rows([['Message', c.error || ''], ['Answer of the provider', c.detail || ''], ['Setting', c.setting || ''], ['Cache', cacheText(c)], ['Last updated', c.collected_at ? { html: when(c.collected_at) } : 'Not recorded'], ['Requests', requestText(c)]])}
        ${list(c.sections).length ? `<div><h5 class="shx-head">Missing parts</h5>${table(['Part', 'Result', 'Reason'], c.sections.map(s => `<tr><td><strong>${esc(sectionName(s))}</strong></td><td>${badge('medium', Object.hasOwn(PARTS, s.status) ? PARTS[s.status] : stateOf(s)[0])}</td><td>${esc(s.error || 'The provider gave no reason.')}</td></tr>`).join(''))}</div>` : ''}</div>`;
    function sources() {
        const { coverage, data } = view, r = data.requests, upTo = n => `Up to ${Number(n) || 0}, estimate`;
        if (!coverage.length) return empty('Sources were not recorded', 'This result does not state which sources were asked. A missing source is no negative result.');
        const ORDER = ['full', 'partly', 'failed', 'idle'], order = source => ORDER.indexOf(groupOf(source)), n = tally();
        const accounting = `${r ? rows([['Highest number, both steps', upTo(requestTotal())], ...(view.before ? [['First seed lookup', upTo(view.before)]] : []), [view.before ? 'Repeated seed lookup' : 'Seed lookup', upTo(r.seed_max)], [view.run ? 'Search for related hosts' : 'Search for related hosts, not sent yet', upTo(r.expansion_max)]]) : ''}
            ${actual().length ? `<h5 class="shx-head">What was sent</h5>${rows([['Requests', 'attempted'], ['Successful', 'succeeded'], ['Failed', 'failed'], ['Repeated', 'retried'], ['Answers from a cache', 'answers_from_cache'], ['Answers used again', 'answers_from_preview']].map(([label, name]) => [label, sentTotal(name) === null ? 'Not measured' : sentTotal(name).toLocaleString()]).concat([['Provider credits', 'Unknown']]))}
                ${note(`Counted HTTP requests${view.earlier ? ' of the seed lookup and this search' : ''}. Providers charge credits by their own rules, so this number is not what they charge.${notMeasured().length ? ` Not measured: ${notMeasured().join(', ')}.` : ''}`)}` : ''}`;
        const total = sentTotal('attempted');
        const live = source => source.steps.filter(row => stateOf(row)[2]), sum = (rows_, read) => rows_.reduce((all, row) => all + read(row), 0);
        const requests = source => { const rows_ = live(source), known = rows_.filter(row => row.requests), n_ = sum(known, row => row.requests.attempted) + sum(rows_, row => row.requests_lookup || 0), bad = sum(known, row => row.requests.failed); return rows_.length < 2 ? requestText(rows_[0] || source.steps[0]) : n_ ? `${n_} sent${bad ? `, ${bad} failed` : ''}${known.length < rows_.length ? ', part not measured' : ''}` : uniq(rows_.map(requestText)).join('; '); };
        const records = source => { const rows_ = live(source).filter(row => typeof row.records === 'number'); return rows_.length ? rows_.map(row => `<div>${row.records.toLocaleString()} <span class="vtr-muted">${row.phase === 'seed' ? 'seed' : 'search'}</span></div>`).join('') : muted(live(source).length ? 'Not counted' : '–'); };
        const limits = source => source.steps.length === 1 ? coverageText(source.steps[0]) || 'Answered' : source.steps.every(row => row.status === 'complete' && !coverageText(row)) ? 'Both steps answered' : source.steps.map(row => `${stepName(row)}: ${row.status === 'complete' ? 'answered' : coverageText(row) || stateOf(row)[0].toLowerCase()}`.replace(/\.$/, '')).join('. ') + '.';
        const steps = coverage.length, asked = coverage.filter(row => stateOf(row)[2]).length, fact = (value, label) => `<div><strong>${value}</strong><span>${label}</span></div>`;
        return `<section>${head('Sources', 'What happened at each source. A source that was not asked or did not answer says nothing about the seed.')}
            <div class="infra-metrics is-small">${fact(n.all, n.all === 1 ? 'source' : 'sources')}${fact(n.full, 'answered fully')}${fact(n.partly, 'partly answered')}${fact(n.failed, 'without an answer')}${fact(n.idle, 'not asked')}</div>
            ${O.grid(gridId('sources'), view.sources, { always: true, many: 'sources', heads: ['Source', 'Status', 'Records', 'Coverage and limits', 'Requests', 'Last updated'],
                row: (c, toggle) => `<tr><td class="infra-source">${toggle}${providerCell(c.name)}${c.steps.length > 1 ? `<small>${c.steps.length} steps</small>` : `<small>${stepName(c.steps[0])}</small>`}</td><td>${badge(c.state[1], c.state[0])}</td><td>${records(c)}</td><td class="infra-note">${esc(limits(c))}</td><td>${requests(c)}</td><td>${when(c.updated) || muted(live(c).length ? 'Not recorded' : '–')}</td></tr>`,
                text: c => [provider(c.name), c.state[0], ...c.steps.flatMap(row => [stepName(row), row.error, coverageText(row)])].join(' '), filters: [{ key: 'result', label: 'Statuses', of: c => c.state[0] }, { key: 'step', label: 'Steps', of: c => c.steps.map(stepName) }],
                sort: { result: ['Answered sources first', (a, b) => order(a) - order(b) || compare(provider(a.name), provider(b.name))], problems: ['Incomplete sources first', (a, b) => ['partly', 'failed', 'full', 'idle'].indexOf(groupOf(a)) - ['partly', 'failed', 'full', 'idle'].indexOf(groupOf(b)) || compare(provider(a.name), provider(b.name))], source: ['Sort by source', by(c => provider(c.name))] },
                detail: c => c.steps.map(row => `<div class="infra-step"><h5>${stepName(row)} ${badge(stateOf(row)[1], stateOf(row)[0])}</h5>${stateOf(row)[2] ? sourceDetail(row) : note(coverageText(row) || REASONS[row.status] || 'Not asked.')}</div>`).join('') })}
            <details class="vtr-more"><summary>Request accounting <span>${total === null ? 'not measured' : `${total.toLocaleString()} HTTP requests`} for ${asked} of ${plural(steps, 'step')} at ${plural(n.all, 'source')}</span></summary><div>${note('A source can take part in two steps, the lookup of the seed and the search for related hosts. One step can need several HTTP requests or none, when a saved answer is used.')}${accounting}</div></details></section>`;
    }

    // ---- Overview ----
    const jump = (tab, label) => `<button type="button" class="sigma-btn-secondary hd-small" data-infra-tab="${tab}">${esc(label)}</button>`;
    function overview() {
        const { data, technical, context, hosts, candidates, run, intelligence: items } = view, reason = notSearched(), silent = noObservations(), found = intel_.findings(items, data);
        const missingHosts = notSaved('candidates'), codes = uniq([...technical, ...context, ...hosts, ...candidates].flatMap(i => list(i.limitations)));
        const related = !run ? 'Related hosts were not searched yet.' : reason ? `Related hosts: ${reason.charAt(0).toLowerCase()}${reason.slice(1)}.` : !candidates.length ? notSaved('candidates') ? 'The engines returned hosts, but none of them could be saved.' : 'The engines returned no other host.'
            : `The engines returned ${plural(candidates.length, 'host')}: ${[[count('same_technical_value'), 'with the same technical value'], [count('same_context_only'), 'with only general values in common'], [count('search_result_only'), 'without any searched value in the record'], [candidates.filter(c => !Object.hasOwn(RELATIONSHIPS, c.relationship)).length, 'not classified']].filter(([n]) => n).map(([n, text]) => `${n} ${text}`).join(', ')}.`;
        const nothing = silent ? 'No source answered the seed lookup, so nothing is known about the seed here.' : technical.length ? `${plural(uniq(technical.flatMap(names)).length, 'source')} reported ${plural(technical.length, 'technical observation')} of the seed, and no assessment, threat label or service.` : 'The sources that answered reported nothing of note about the seed.';
        const problems = view.sources.filter(source => ['partly', 'failed'].includes(groupOf(source))), idle = phase('seed').filter(row => row.status === 'not_configured');
        const shared = data.seed_overview?.shared || {};
        const coverageBody = `${rows([['Observations', silent || `${technical.length.toLocaleString()} technical, ${context.length.toLocaleString()} general${notSaved('observations')}`], ['Seed-associated hosts', silent || hosts.length.toLocaleString() + notSaved('associated_hosts')],
                ['Infrastructure', sharedOf(shared.status ? { shared } : {}) ? `${SHARED_KINDS[shared.category] || 'Shared service'}, ${shared.status === 'confirmed_shared' ? 'documented' : 'not confirmed'}` : { html: '<span title="MANTIS knows only a short list of shared services. Unknown does not mean that the seed is dedicated or safe.">Unknown whether shared</span>' }],
                ['Incomplete sources', problems.length ? { html: uniq(problems.map(source => source.state[0])).map(state => `<div>${esc(state)}: ${some(problems.filter(source => source.state[0] === state).map(source => provider(source.name)), 4)}</div>`).join('') } : ''], ['Not configured', idle.length ? idle.map(row => provider(row.provider)).join(', ') : '']])}
            ${limitTexts(codes).length ? `<details class="vtr-more"><summary>Limits of this evidence <span>${plural(limitTexts(codes).length, 'note')}</span></summary><div><ul class="infra-list">${limitTexts(codes).map(text => `<li>${esc(text)}</li>`).join('')}</ul></div></details>` : ''}`;
        const n = intel_.counts(items, data), none = silent ? 'Unavailable' : 'None reported';
        const tile = (label, value, small, go, plain) => `<button type="button" class="infra-metric" ${go}><span>${label}</span><strong${plain ? ' class="is-text"' : ''}>${esc(value)}</strong><small>${esc(small)}</small></button>`, at = part => `data-infra-tab="observations" data-infra-part="${part}"`;
        const amount = (label, value, small, part, always) => value ? tile(label, value.toLocaleString(), small, at(part)) : always ? `<div class="infra-metric"><span>${label}</span><strong class="is-text">${notSaved('intelligence') ? 'Not saved' : none}</strong><small>${silent ? 'No source answered' : 'By the sources that answered'}</small></div>` : '';
        const metrics = [amount('Threat statements', n.threats, `From ${plural(n.threatSources, 'source')}`, 'threat', true), amount('Services', n.services, n.technologies ? `${plural(n.technologies, 'technology', 'technologies')} named` : 'Seen by scans', 'services', true), amount('CVEs by version', n.vulnerabilities, 'Not confirmed', 'vulnerabilities'),
            amount('Exposure', n.exposure, `Reported by ${plural(n.exposureSources, 'source')}`, 'directories'), amount('Fingerprints', technical.length, 'Recorded for the seed', 'fingerprints'),
            tile('Related hosts', !run ? 'Not examined' : reason ? 'Not available' : missingHosts ? 'Not saved' : candidates.length ? candidates.length.toLocaleString() : 'None found', !run ? 'Search not started' : reason || (count('same_technical_value') ? `${count('same_technical_value')} with the same value` : 'In the answers received'), 'data-infra-tab="relationships"', !run || reason || !candidates.length)].join('');
        const main = [intel_.threatCard(items), intel_.serviceCard(items)].filter(Boolean), side = [intel_.exposureCard(items, data), intel_.etugenCard(items), intel_.card('checklist', 'Coverage and Limitations', coverageBody, `<button type="button" class="infra-link" data-infra-tab="sources">All sources${icon('chevron_right')}</button>`)].filter(Boolean);
        return `<div class="infra-metrics">${metrics}</div>
            <section class="infra-findings"><h4>Key Findings</h4>${found.length ? `<ul>${found.join('')}</ul>` : note(nothing)}<p class="infra-related">${icon('hub')}<span>${esc(related)}</span><button type="button" class="infra-link" data-infra-tab="relationships">Relationships${icon('chevron_right')}</button></p></section>
            <div class="infra-cards${main.length ? '' : ' is-single'}">${main.length ? `<div>${main.join('')}</div>` : ''}<div>${side.join('')}</div></div>
            ${view.leads.length ? `<section data-ai-withheld>${head('Unverified leads', 'The catalog or a signature pack lists the same value. This does not show what the seed runs.', jump('relationships', 'Show leads'))}<ul class="infra-list">${view.leads.slice(0, 5).map(l => `<li>${esc(l.name || 'Unnamed')} ${muted(`through ${uniq(l.evidence.map(e => kindName(e.kind))).join(', ') || 'an unknown value'}`)}</li>`).join('')}${view.leads.length > 5 ? `<li>${view.leads.length - 5} more</li>` : ''}</ul></section>` : ''}`;
    }

    // ---- Page ----
    const TABS = { overview: ['Overview', overview, () => null], observations: ['Infrastructure', () => observations() + (window.IocEnterprise?.infra(view.data.seed_overview?.type, view.seed) || ''), () => null], relationships: ['Relationships', relationships, () => notSearched() ? null : view.candidates.length || null],
        searches: ['Search Details', searches, () => phase('expansion').length || view.queries.length], sources: ['Sources', sources, () => view.sources.length || null] };
    let pane = 'overview';
    /** options: { seed, run, at, before (highest number of requests of the first lookup), tab } */
    function render(root, data, options) {
        serial += 1; // A new result starts with tables without filters.
        view = { ...read(data, options.run), sources: providersOf(list(data.coverage)), seed: options.seed, at: options.at, before: options.before || 0, earlier: options.earlier || null };
        if (Object.hasOwn(TABS, options.tab)) pane = options.tab;
        root.innerHTML = `<div class="vtr shx obx infra-view">${identity()}${notices()}
            <div class="mantis-tabs infra-tabs" role="tablist" aria-label="Result views">${Object.entries(TABS).map(([id, [label, , number]]) => `<button type="button" role="tab" id="infra-tab-${id}" data-infra-tab="${id}" aria-controls="infra-pane-${id}" ${chosen(id === pane)}>${label}${number() === null ? '' : ` <small>${number().toLocaleString()}</small>`}</button>`).join('')}</div>
            ${Object.entries(TABS).map(([id, [label, draw]]) => `<div class="infra-pane" id="infra-pane-${id}" data-infra-pane="${id}" role="tabpanel" aria-labelledby="infra-tab-${id}"${id === pane ? '' : ' hidden'}>${draw()}</div>`).join('')}</div>`;
    }
    /** `part` is an evidence category of the tab Infrastructure. `focus` keeps the keyboard on the tab. */
    function open(root, tab, part, focus) {
        if (!Object.hasOwn(TABS, tab)) return;
        pane = tab;
        choose(root, '[data-infra-tab]', button => button.dataset.infraTab === tab, focus);
        root.querySelectorAll('[data-infra-pane]').forEach(node => { node.hidden = node.dataset.infraPane !== tab; });
        if (part) showCategory(root, part);
        if (focus) return;
        // A link inside a result leads to the new content, also for the keyboard.
        const target = root.querySelector(part ? `[data-infra-cat="${CSS.escape(part)}"]` : `#infra-tab-${tab}`), tabs = root.querySelector('.infra-tabs');
        target?.focus({ preventScroll: true });
        if (tabs && tabs.getBoundingClientRect().top < 0) tabs.scrollIntoView({ block: 'start' });
    }
    /** Arrow keys, Home and End move between tabs and between categories. */
    document.addEventListener('keydown', event => {
        const button = event.target.closest?.('.infra-view [role="tab"]'), group = button?.closest('[role="tablist"]');
        if (!group) return;
        const all = [...group.querySelectorAll('[role="tab"]')], at = all.indexOf(button), last = all.length - 1, back = at ? at - 1 : last, next = at === last ? 0 : at + 1;
        const to = { ArrowRight: next, ArrowDown: next, ArrowLeft: back, ArrowUp: back, Home: 0, End: last }[event.key];
        if (to === undefined) return;
        event.preventDefault();
        const root = button.closest('#infra-hunt-workspace'), { infraTab, infraCat } = all[to].dataset;
        infraCat ? showCategory(root, infraCat, true) : open(root, infraTab, '', true);
    });

    // ---- Export ----
    // A spreadsheet runs a cell that starts with one of these characters as a formula.
    const csvCell = value => {
        const text = String(value ?? '');
        return `"${(/^\s*[=+\-@\uFF1D\uFF0B\uFF0D\uFF20]|^[\t\r\n]/.test(text) ? `'${text}` : text).replace(/"/g, '""')}"`;
    };
    function download(name, text, type) {
        const link = document.createElement('a');
        link.href = URL.createObjectURL(new Blob([text], { type }));
        link.download = name;
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 500);
    }
    /** Saves the rows that the filters of the table leave and whose every source allows it. Returns [message, failed]. */
    function save(name, format) {
        const grid = view && ['hosts', 'relationships'].includes(name) ? O.matching(gridId(name)) : null;
        if (!grid?.items.length) return ['No host matches the filters, so there is nothing to export.', true];
        const items = grid.items.filter(exportable), left = grid.items.length - items.length;
        const why = left ? `${left} of ${plural(grid.items.length, 'host')} ${left === 1 ? 'was' : 'were'} left out, because the terms of at least one of their sources do not clearly allow it.` : '';
        if (!items.length) return [`Nothing was exported. ${why}`, true];
        const records = items.map(item => ({
            value: item.value, type: item.value_type, relationship: item.relationship || null, classification: item.classification || null, verification_status: item.verification_status || null,
            first_seen: item.first_seen || null, last_seen: item.last_seen || null, shared: item.shared || null, limitations: list(item.limitations).map(code => view.texts[code] || code), sources: item.sources,
            ...(hasScore(item) ? { unsupported_legacy_score: item.score } : {}),
            evidence: list(item.evidence).map(({ kind, value, provider: by, source, matched, classification }) => ({ kind, value, provider: by, source, in_record: matched === true, classification })),
            published_context: intel(item),
        }));
        const list_ = name === 'hosts' ? 'associated_hosts' : 'candidates', file = `infra-search-${name}-${Date.now()}.${format}`;
        if (format === 'json') download(file, JSON.stringify({ seed: view.seed, exported_at: new Date().toISOString(), filters: grid.filters, [`withheld_${list_}`]: left, [list_]: records }, null, 2), 'application/json');
        else download(file, [['value', 'type', 'relationship', 'classification', 'first_seen', 'last_seen', 'shared', 'sources', 'evidence_in_record', 'searched_only', 'limitations'],
            ...records.map(r => [r.value, r.type, r.relationship, r.classification, r.first_seen, r.last_seen, r.shared?.status || 'unknown', r.sources.join('|'), ...[true, false].map(found => r.evidence.filter(e => e.in_record === found).map(e => `${e.kind}:${e.value}`).join('|')), r.limitations.join(' ')])]
            .map(row => row.map(csvCell).join(',')).join('\r\n'), 'text/csv');
        return [`Exported ${plural(items.length, 'host')}. ${why}`.trim(), false];
    }

    /** Shows a new title and notes without a new drawing of the tables, so filters and open rows stay. */
    function saved(root, persistence) {
        Object.assign(view.data.persistence, persistence, { restored: view.data.persistence.restored });
        root.querySelector('.infra-seed').outerHTML = identity();
    }

    const intel_ = window.InfraIntel({ esc, list, uniq, plural, provider, shown, valueCell, when, muted, note, table, rows, some, head, mark, badge, icon, compare, newest, safeUrl, seed: () => view.seed, grid: (name, items, cfg) => O.grid(gridId(name), items, { always: true, sizes: [10, 25, 50, 100], ...cfg }) });

    window.InfraResults = { render, open, category: showCategory, save, saved, shown: value => shown('', value) };
})();

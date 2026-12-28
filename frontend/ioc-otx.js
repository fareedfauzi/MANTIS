/**
 * AlienVault OTX results of an IOC lookup. Pulses are community reports: they stay separate records, and only equal pulse IDs are the same pulse.
 */
(() => {
    const M = window.MantisUtils, esc = M.escapeHtml, icon = M.icon;
    const { rows, more, table, copyBtn, external, list, plain, has, count, sentence, readable } = window.IocVirusTotal.ui;
    const { utc } = window.IocThreatFox;

    const NAME_KEYS = ['display_name', 'name', 'username', 'value', 'country', 'label', 'id'];
    const nameOf = v => typeof v === 'string' ? v.trim() : v && typeof v === 'object' ? String(NAME_KEYS.map(k => v[k]).find(x => typeof x === 'string' && x.trim()) || '').trim() : '';
    const names = v => [...new Set((Array.isArray(v) ? v : has(v) ? [v] : []).map(nameOf).filter(Boolean))];
    const normOf = data => plain(data.normalized), sectionOf = (data, name) => { const s = plain(data[name]); return s.error ? {} : s; };
    const number = v => typeof v === 'number' && Number.isFinite(v) ? v : null;
    const chips = (items, max = 20) => items.length ? `<div class="vtr-tags">${items.slice(0, max).map(t => `<span class="vtr-tag">${esc(t)}</span>`).join('')}${items.length > max ? `<details><summary>${items.length - max} more</summary>${items.slice(max).map(t => `<span class="vtr-tag">${esc(t)}</span>`).join('')}</details>` : ''}</div>` : '';
    const mono = (v, label) => v ? { html: `<span class="tfx-value"><code>${esc(v)}</code>${copyBtn(v, label)}</span>` } : '';

    // ---- Pulses ----
    function pulse(raw, norm) {
        const p = { ...plain(norm), ...plain(raw) }, reported = [p.indicator_count, p['indicator-count'], p.indicators_count].map(number).find(v => v !== null) ?? null;
        const embedded = list(p.indicators).filter(i => i && typeof i === 'object' && i.indicator);
        return { id: nameOf(p.id) || String(p.id ?? ''), title: nameOf(p.name) || 'Untitled pulse', description: typeof p.description === 'string' ? M.plainText(p.description).trim() : '', author: nameOf(p.author_name) || nameOf(p.author),
            created: p.created || '', modified: p.modified || '', tags: names(p.tags), references: names(p.references), tlp: String(p.tlp || p.TLP || '').toLowerCase(), isPublic: p.public, adversary: nameOf(p.adversary),
            malware: names(p.malware_families), attack: names(p.attack_ids?.map?.(a => typeof a === 'object' ? a.display_name || a.id : a)), countries: names(p.targeted_countries), industries: names(p.industries),
            // Earlier versions stored 0 when OTX sent no count.
            total: reported || (raw && !norm ? reported : null) || (embedded.length || null), embedded };
    }
    /** Pulses of a response in the order OTX sent them. The original record completes what older normalization left out. */
    function pulsesOf(data) {
        const info = plain(sectionOf(data, 'general').pulse_info), raw = [info.pulses, data.results, data.pulses].find(Array.isArray) || [], norm = [normOf(data).pulses, data.normalized_pulses].find(Array.isArray) || [];
        const byId = new Map(norm.map(p => [String(p.id || ''), p])), seen = new Set(), source = raw.length ? raw.filter(r => r && typeof r === 'object').map(r => pulse(r, byId.get(String(r?.id || '')))) : norm.map(n => pulse(null, n));
        return source.filter(p => !p.id || (!seen.has(p.id) && seen.add(p.id)));
    }
    const totalOf = (data, pulses) => [normOf(data).overview?.pulse_count, plain(sectionOf(data, 'general').pulse_info).count, data.count].map(number).find(v => v !== null) ?? pulses.length;

    const TLP = { white: ['TLP:WHITE', 'neutral'], clear: ['TLP:CLEAR', 'neutral'], green: ['TLP:GREEN', 'valid'], amber: ['TLP:AMBER', 'medium'], red: ['TLP:RED', 'critical'] };
    const tlp = value => value ? M.badge((TLP[value] || [0, 'neutral'])[1], (TLP[value] || [`TLP:${value.toUpperCase()}`])[0], 'Sharing restriction set by the author') : '';
    const pulseUrl = id => id ? `https://otx.alienvault.com/pulse/${encodeURIComponent(id)}` : '';
    const attackLink = text => { const id = /\bT\d{4}(?:\.\d{3})?\b/.exec(text)?.[0]; return id ? external(`https://attack.mitre.org/techniques/${id.replace('.', '/')}/`, text) : esc(text); };
    const links = refs => refs.length ? `<ul class="vtr-names">${refs.map(r => `<li>${M.safeUrl(r) ? external(r, r.length > 110 ? `${r.slice(0, 110)}...` : r) : esc(r)}</li>`).join('')}</ul>` : '';

    function pulseBody(p) {
        return `${p.description ? (p.description.length > 600 ? `<p class="otr-text">${esc(p.description.slice(0, 600))}...</p>${more('Full description', `<p class="otr-text">${esc(p.description)}</p>`)}` : `<p class="otr-text">${esc(p.description)}</p>`) : '<p class="vtr-note">The author gave no description.</p>'}
            ${rows([['Pulse ID', mono(p.id, 'pulse ID')], ['Created', utc(p.created)], ['Modified', utc(p.modified)], ['Visibility', p.isPublic === undefined || p.isPublic === null ? '' : Number(p.isPublic) ? 'Public' : 'Private'],
                ['Adversary named by the author', p.adversary], ['Malware families named by the author', p.malware.join(', ')], ['ATT&CK techniques', p.attack.length ? { html: p.attack.map(attackLink).join(', ') } : ''], ['Targeted countries', p.countries.join(', ')], ['Industries', p.industries.join(', ')]])}
            ${p.tags.length ? `<h4>Tags</h4>${chips(p.tags)}` : ''}${p.references.length ? `<h4>References</h4>${links(p.references)}` : ''}
            <div class="vtr-actions">${p.id ? `<button type="button" class="sigma-btn-secondary hd-small" data-otx="indicators">${icon('list_alt')} View Indicators</button><a class="sigma-btn-secondary hd-small" href="${esc(pulseUrl(p.id))}" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} Open in OTX</a>` : ''}
                <button type="button" class="sigma-btn-secondary hd-small" data-otx="case">${icon('add')} Add Pulse to Case</button></div><div data-otx-indicators></div>`;
    }
    const pulseHtml = (p, index) => `<details class="vtr-more tfx-fold" data-pulse="${index}"><summary><strong>${esc(p.title)}</strong>${tlp(p.tlp)} <span>${esc([p.author ? `by ${p.author}` : 'author not stated', utc(p.modified || p.created), p.total === null ? 'indicator count not reported' : count(p.total, 'indicator')].filter(Boolean).join(', '))}</span></summary><div></div></details>`;

    const views = new WeakMap(), SIZE = 10;
    const viewOf = run => { if (!views.has(run)) views.set(run, { q: '', sort: 'modified', page: 1, loaded: new Map() }); return views.get(run); };
    function explorerList(pulses, view, total) {
        const q = view.q.trim().toLowerCase(), key = view.sort;
        const found = pulses.map((p, i) => [p, i]).filter(([p]) => !q || [p.title, p.author, ...p.tags].some(t => t.toLowerCase().includes(q))).sort(([a], [b]) => String(b[key]).localeCompare(String(a[key])));
        const pages = Math.max(1, Math.ceil(found.length / SIZE));
        view.page = Math.min(Math.max(1, view.page), pages);
        const shown = found.slice((view.page - 1) * SIZE, view.page * SIZE);
        return `<p class="vtr-note" role="status">${total > pulses.length ? `OTX reports ${total.toLocaleString()} associated pulses and sent ${pulses.length.toLocaleString()} of them. ` : ''}${q ? `${count(found.length, 'pulse')} of ${pulses.length} match the search.` : `${count(pulses.length, 'pulse')} loaded.`}</p>
            ${shown.map(([p, i]) => pulseHtml(p, i)).join('') || '<p class="vtr-note">No pulse matches the search.</p>'}
            ${pages > 1 ? pager('page', view.page, pages, found.length, SIZE, 'pulses') : ''}`;
    }
    const pager = (act, page, pages, total, size, noun) => `<div class="sigma-pagination-bar otr-pager" style="display:flex"><span class="sigma-pagination-info">Showing ${((page - 1) * size + 1).toLocaleString()}-${Math.min(page * size, total).toLocaleString()} of ${total.toLocaleString()} ${noun}</span>
        <div class="sigma-pagination-controls"><button type="button" class="sigma-page-btn" data-otx="${act}" data-page="${page - 1}"${page <= 1 ? ' disabled' : ''}>${icon('chevron_left')} Prev</button><span class="vtr-note">Page ${page} of ${pages}</span><button type="button" class="sigma-page-btn" data-otx="${act}" data-page="${page + 1}"${page >= pages ? ' disabled' : ''}>Next ${icon('chevron_right')}</button></div></div>`;
    const explorer = (pulses, total) => `<div class="vtr otr-explorer" data-otx-explorer>
            <div class="vtr-rel-head"><input type="search" class="sigma-filter-select" data-otx-search placeholder="Search title, author or tag" aria-label="Search pulses"><select class="sigma-filter-select" data-otx-sort aria-label="Sort pulses"><option value="modified">Last modified first</option><option value="created">Newest first</option></select></div>
            <div class="vtr" data-otx-list>${explorerList(pulses, { q: '', sort: 'modified', page: 1 }, total)}</div>
            <p class="vtr-note">A pulse lists indicators its author collected, including test, training and shared infrastructure. The number of pulses is neither a maliciousness score nor independent confirmation, and the other indicators of a pulse are not evidence about the searched one.</p></div>`;

    // ---- File analysis ----
    const ENGINES = { avg: 'AVG', avast: 'Avast', clamav: 'ClamAV', msdefender: 'Windows Defender', adobemalwarescanner: 'Adobe Malware Classifier' };
    function analysisOf(data) {
        const wrap = [sectionOf(data, 'analysis'), plain(normOf(data).analysis)].find(a => a.analysis) || {}, a = plain(wrap.analysis);
        if (!Object.keys(a).length) return null;
        const plugins = plain(a.plugins), info = plain(plain(a.info).results), engines = [], rules = [], alerts = [], other = [];
        const flat = v => (Array.isArray(v) ? v : has(v) ? [v] : []);
        for (const [key, plugin] of Object.entries(plugins)) {
            const r = plain(plain(plugin).results), before = engines.length + rules.length + alerts.length, output = { ...r, ...plain(plain(plugin).result) };
            if (key.startsWith('yara')) flat(r.detection).forEach(d => rules.push(typeof d === 'object' ? { name: nameOf(d) || d.rule_name || 'Unnamed rule', category: Array.isArray(d.category) ? d.category.join(', ') : d.category || '', source: 'YARA' } : { name: String(d), category: '', source: 'YARA' }));
            else if (ENGINES[key] || (typeof r.detection === 'string')) engines.push({ name: ENGINES[key] || key, result: flat(r.detection).map(d => typeof d === 'object' ? nameOf(d) : String(d)).filter(Boolean).join(', ') });
            flat(r.alerts).forEach(x => alerts.push({ source: ENGINES[key] || key, text: typeof x === 'object' ? nameOf(x) || flatten(x).map(([k, y]) => `${k}: ${y}`).join(', ') : String(x) }));
            const cuckoo = plain(plain(plugin).result);
            flat(plain(cuckoo.suricata).rules).forEach(x => rules.push({ name: nameOf(x) || String(x), category: '', source: 'Suricata' }));
            if (engines.length + rules.length + alerts.length === before && Object.values(output).some(has)) other.push([key, output]);
        }
        return { info, at: a.datetime_int || '', malware: nameOf(wrap.malware) || names(wrap.malware).join(', '), pageType: nameOf(wrap.page_type), tlp: nameOf(plain(a.metadata).tlp).toLowerCase(), engines, rules, alerts, other };
    }
    function analysisHtml(a) {
        const hits = a.engines.filter(e => e.result), clean = a.engines.filter(e => !e.result), na = '<span class="vtr-na">No detection reported</span>';
        const engineRow = e => `<tr><td>${esc(e.name)}</td><td>${e.result ? `<span class="vtr-mono">${esc(e.result)}</span>` : na}</td></tr>`, ruleRow = r => `<tr><td class="vtr-mono">${esc(r.name)}</td><td>${esc(r.category) || '<span class="vtr-na">Not stated</span>'}</td><td>${esc(r.source)}</td></tr>`;
        const cut = (items, heads, row) => table(heads, items.slice(0, 15).map(row).join('')) + (items.length > 15 ? more('More', table(heads, items.slice(15).map(row).join('')), String(items.length - 15)) : '');
        return `${rows([['File type', a.info.file_type], ['File class', a.info.file_class], ['File size', number(Number(a.info.filesize)) && has(a.info.filesize) ? M.formatBytes(Number(a.info.filesize)) : ''], ['Analyzed by OTX', utc(a.at) || 'Not reported'], ['Sharing', a.tlp ? { html: tlp(a.tlp) } : ''], ['Malware label', a.malware],
                ['MD5', mono(a.info.md5, 'MD5')], ['SHA-1', mono(a.info.sha1, 'SHA-1')], ['SHA-256', mono(a.info.sha256, 'SHA-256')], ['SSDEEP', mono(a.info.ssdeep, 'SSDEEP')]])}
            ${a.engines.length ? `<h4>Engine Findings <small>${hits.length} of ${count(a.engines.length, 'engine')} reported a detection</small></h4>${table(['Engine', 'Reported name'], [...hits, ...clean].map(engineRow).join(''))}` : ''}
            ${a.rules.length ? `<h4>Rule Matches <small>${count(a.rules.length, 'rule')}, listed apart from engines</small></h4>${cut(a.rules, ['Rule', 'Category', 'Type'], ruleRow)}` : ''}
            ${a.alerts.length ? `<h4>Analysis Alerts</h4>${cut(a.alerts, ['Alert', 'Reported by'], x => `<tr><td>${esc(sentence(x.text))}</td><td>${esc(x.source)}</td></tr>`)}` : ''}
            ${!a.engines.length && !a.rules.length && !a.alerts.length ? '<p class="vtr-note">The analysis contains no engine findings, rule matches or alerts. This does not show that the file is harmless.</p>' : ''}
            ${a.other.length ? `<h4>Other Analysis Output</h4>${a.other.map(([key, output]) => more(sentence(key), readable(output))).join('')}` : ''}`;
    }

    // ---- Reputation, location and observations ----
    const errorsOf = data => ({ ...Object.fromEntries(['reputation', 'geo', 'malware', 'url_list', 'passive_dns', 'analysis'].filter(s => plain(data[s]).error).map(s => [s, String(data[s].error)])), ...plain(data.section_errors) });
    /** OTX does not document the scale of its reputation value, so it is shown as received. */
    function reputationOf(data, type) {
        if (type !== 'ip') return { applies: false, label: '' };
        if (errorsOf(data).reputation) return { applies: true, label: 'Could not be collected' };
        const value = plain(data.reputation).reputation, summary = sectionOf(data, 'general').reputation;
        if (value && typeof value === 'object') return { applies: true, label: 'Record available', record: value };
        const n = number(value) ?? number(summary);
        return n === null ? { applies: true, label: 'No reputation data' } : { applies: true, label: `${n} (OTX does not document the scale)` };
    }
    const place = v => has(v) && !/^(n\/a|none|null|unknown)$/i.test(String(v)) ? String(v) : '';
    function geoOf(data) {
        const g = { ...sectionOf(data, 'general'), ...plain(plain(normOf(data).infrastructure).geo), ...sectionOf(data, 'geo') };
        if (g.error) delete g.error;
        const lat = number(Number(g.latitude)), lon = number(Number(g.longitude)), located = has(g.latitude) && has(g.longitude) && !(lat === 0 && lon === 0);
        return [['Country', [place(g.country_name), place(g.country_code) && place(g.country_name) ? `(${g.country_code})` : place(g.country_code)].filter(Boolean).join(' ')], ['Region', place(g.region)], ['City', place(g.city)], ['Postal code', place(g.postal_code)], ['Coordinates', located ? `${lat}, ${lon}` : ''], ['Network (ASN)', place(g.asn)], ['Continent', place(g.continent_code)]].filter(([, v]) => v);
    }
    const flatten = (value, prefix = '') => Object.entries(plain(value)).flatMap(([k, v]) => v && typeof v === 'object' && !Array.isArray(v) ? flatten(v, `${prefix}${k} `) : has(v) && !(Array.isArray(v) && !v.length) ? [[sentence(prefix + k), Array.isArray(v) ? v.map(x => typeof x === 'object' ? nameOf(x) ? `${nameOf(x)}${has(x?.count) ? ` (${x.count})` : ''}` : flatten(x).map(([k, y]) => `${k}: ${y}`).join(', ') : x).join(', ').slice(0, 800) : String(v)]] : []);

    function observations(data) {
        const infra = plain(normOf(data).infrastructure), pdns = list(infra.passive_dns), urls = list(infra.urls), malware = list(normOf(data).malware), out = [];
        const na = '<span class="vtr-na">Not reported</span>', cell = v => v ? `<span class="tfx-value"><code>${esc(v)}</code>${copyBtn(v, 'value')}</span>` : na;
        const block = (title, items, heads, row, total) => { if (items.length) out.push(more(title, table(heads, items.slice(0, 25).map(row).join('')) + (items.length > 25 ? more(`Show the other ${(items.length - 25).toLocaleString()} loaded records`, table(heads, items.slice(25).map(row).join(''))) : ''), number(total) > items.length ? `${items.length} of ${total.toLocaleString()} loaded` : String(items.length), true)); };
        block('Passive DNS', pdns, ['Host name', 'Address', 'Type', 'First seen', 'Last seen'], r => `<tr><td>${cell(r.hostname)}</td><td>${cell(r.address)}</td><td>${esc(r.record_type)}</td><td>${esc(utc(r.first)) || na}</td><td>${esc(utc(r.last)) || na}</td></tr>`, sectionOf(data, 'passive_dns').count);
        block('URLs', urls, ['URL', 'Observed', 'HTTP status'], r => `<tr><td>${cell(r.url)}</td><td>${esc(utc(r.date)) || na}</td><td>${Number(r.httpcode) ? esc(r.httpcode) : na}</td></tr>`, sectionOf(data, 'url_list').full_size);
        block('Associated Malware', malware, ['File hash', 'Detections', 'Observed'], r => { const d = Object.entries(plain(r.detections)).filter(([, v]) => has(v)); return `<tr><td>${cell(r.hash)}</td><td>${d.length ? d.map(([e, v]) => `${esc(ENGINES[e] || e)}: <span class="vtr-mono">${esc(v)}</span>`).join('<br>') : r.detection ? esc(r.detection) : na}</td><td>${esc(typeof r.timestamp === 'number' ? utc(new Date(r.timestamp * 1000).toISOString()) : utc(r.timestamp)) || na}</td></tr>`; }, sectionOf(data, 'malware').count);
        return out.join('');
    }

    const TYPES = { IPv4: 'IPv4 address', IPv6: 'IPv6 address', domain: 'Domain', hostname: 'Host name', url: 'URL', file: 'File hash', FileHash: 'File hash' };
    const SECTIONS = { reputation: 'reputation', geo: 'geolocation', malware: 'malware associations', url_list: 'URLs', passive_dns: 'passive DNS', analysis: 'file analysis' };
    function sections(data, { indicator, type, at }) {
        const pulses = pulsesOf(data), general = sectionOf(data, 'general'), analysis = analysisOf(data), geo = geoOf(data), rep = reputationOf(data, type), seen = observations(data), failed = Object.entries(errorsOf(data));
        const keyword = Array.isArray(data.results), total = totalOf(data, pulses), notes = list(general.validation).map(v => nameOf(plain(v).message) || nameOf(v)).filter(Boolean);
        if (!pulses.length && !total && !analysis && !geo.length && !rep.record && !seen && !notes.length && !failed.length) return [];
        const cards = [], part = (title, symbol, html) => cards.push({ title, icon: symbol, html: `<div class="vtr vt-details-grid">${html}</div>` });
        const dates = pulses.flatMap(p => [p.modified || p.created]).filter(Boolean).sort();
        part('Intelligence Overview', 'description', `${rows([['Indicator type', keyword ? 'Pulse search' : TYPES[normOf(data).overview?.indicator_type] || TYPES[general.type] || general.type_title || ''], [keyword ? 'Pulses found' : 'Associated pulses', `${total.toLocaleString()}${total > pulses.length ? `, ${pulses.length} loaded` : ''}`],
                ['File analysis', type === 'hash' ? errorsOf(data).analysis ? 'Could not be collected' : analysis ? 'Available' : 'Not available' : ''], ['File type', analysis?.info.file_type], ['OTX reputation', rep.applies ? rep.label : ''], ['Country', geo.find(([k]) => k === 'Country')?.[1]],
                ['Latest pulse change', utc(dates.at(-1))], ['Collected by MANTIS', at ? utc(new Date(at).toISOString()) : '']])}
            ${notes.length ? `<p class="vtr-note">OTX notes on this indicator: ${esc(notes.join('; '))}.</p>` : ''}
            ${failed.length ? `<p class="vtr-note is-warn">Some OTX sections could not be collected: ${esc(failed.map(([k, e]) => `${SECTIONS[k] || k} (${e})`).join(', '))}.</p>` : ''}
            ${!pulses.length && !total ? '<p class="vtr-note">OTX has metadata but no pulse for this indicator. This is not a threat finding, and it does not show that the indicator is benign.</p>' : ''}`);
        if (analysis) part('File Analysis', 'science', analysisHtml(analysis));
        if (geo.length || rep.record) part('Reputation and Metadata', 'public', `${rep.record ? `<h4>Reputation Record</h4>${rows(flatten(rep.record).slice(0, 24))}` : ''}${geo.length ? `${rep.record ? '<h4>Location</h4>' : ''}${rows(geo)}<p class="vtr-note">The location is approximate and describes the network registration, not an operator.</p>` : ''}`);
        if (pulses.length) part(keyword ? 'Pulses' : 'Associated Pulses', 'hub', explorer(pulses, total));
        if (seen) part('Historical Observations', 'history', seen);
        return cards;
    }

    // ---- Pulse indicators ----
    const ROWS = 25;
    function indicatorTable(state, p) {
        const q = state.q.toLowerCase(), types = [...new Set(state.items.map(i => i.type || 'other'))].sort(), found = state.items.filter(i => (!state.type || (i.type || 'other') === state.type) && (!q || [i.indicator, i.title, i.description].some(v => String(v || '').toLowerCase().includes(q))));
        const pages = Math.max(1, Math.ceil(found.length / ROWS)); state.page = Math.min(Math.max(1, state.page), pages);
        const row = i => `<tr><td><span class="tfx-value"><code>${esc(nameOf(i.indicator) || i.value || '')}</code>${copyBtn(nameOf(i.indicator) || i.value || '', 'indicator')}</span></td><td>${esc(i.type || 'Other')}</td><td>${esc([nameOf(i.title), typeof i.description === 'string' ? i.description : '', nameOf(i.role)].filter(Boolean).join('. ').slice(0, 300)) || '<span class="vtr-na">Not described</span>'}</td><td>${esc(utc(i.created)) || '<span class="vtr-na">Not reported</span>'}</td></tr>`;
        return `<p class="vtr-note" role="status">${count(state.items.length, 'indicator')} of this pulse loaded${state.partial ? `. The pulse has more${p.total ? ` (${p.total.toLocaleString()})` : ''}, see OTX for the rest` : ''}. ${tlp(p.tlp)}</p>
            ${table(['Indicator', 'Type', 'Context', 'Added'], found.slice((state.page - 1) * ROWS, state.page * ROWS).map(row).join('') || '<tr><td colspan="4">No indicator matches the filter.</td></tr>')}${pages > 1 ? pager('rows', state.page, pages, found.length, ROWS, 'indicators') : ''}`;
    }
    const indicatorTools = state => `<h4>Indicators of This Pulse</h4><div class="vtr-rel-head"><input type="search" class="sigma-filter-select" data-otx-filter placeholder="Filter indicators" aria-label="Filter indicators"><select class="sigma-filter-select" data-otx-type aria-label="Indicator type"><option value="">All types</option>${[...new Set(state.items.map(i => i.type || 'other'))].sort().map(t => `<option>${esc(t)}</option>`).join('')}</select></div><div class="vtr" data-otx-rows></div>`;

    const runOf = node => window.IocSearch.runFor(node.closest('.result-block'));
    const contextOf = node => { const run = runOf(node), box = node.closest('[data-pulse]'), p = box && pulsesOf(run.results.alienvault)[box.dataset.pulse]; return { run, box, p, view: viewOf(run), state: p && viewOf(run).loaded.get(p.id) }; };
    const drawList = node => { const { run, view } = contextOf(node), data = run.results.alienvault, pulses = pulsesOf(data); node.closest('[data-otx-explorer]').querySelector('[data-otx-list]').innerHTML = explorerList(pulses, view, totalOf(data, pulses)); };
    const drawRows = c => { c.box.querySelector('[data-otx-rows]').innerHTML = indicatorTable(c.state, c.p); };

    const complete = p => p.embedded.length > 0 && (p.total === null || p.total <= p.embedded.length);
    async function loadIndicators(button) {
        const c = contextOf(button), target = c.box.querySelector('[data-otx-indicators]');
        if (target.childElementCount && !target.querySelector('[role="alert"]')) { target.innerHTML = ''; button.innerHTML = `${icon('list_alt')} View Indicators`; return; }
        if (!c.state) {
            if (complete(c.p)) c.view.loaded.set(c.p.id, { items: c.p.embedded, q: '', type: '', page: 1, partial: false });
            else {
                button.disabled = true; button.innerHTML = `${icon('progress_activity', 'ms-spin')} Loading Indicators`;
                try {
                    const response = await fetch('/api/otx-pulse-indicators', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ pulse_id: c.p.id, otx_key: document.getElementById('otx-key')?.value.trim() || localStorage.getItem('ioc_otx_key') || '', limit: 200 }) });
                    const answer = await response.json().catch(() => ({}));
                    if (!response.ok || answer.error) throw new Error(typeof answer.error === 'string' ? answer.error : `The indicators could not be loaded (HTTP ${response.status}).`);
                    c.view.loaded.set(c.p.id, { items: list(answer.indicators), q: '', type: '', page: 1, partial: !!(answer.has_more || answer.incomplete) });
                } catch (error) {
                    target.innerHTML = `<p class="vtr-note is-warn" role="alert">${esc(error.message)}</p>`;
                    button.innerHTML = `${icon('refresh')} Try Again`;
                    return;
                } finally { button.disabled = false; }
            }
            c.state = c.view.loaded.get(c.p.id);
        }
        Object.assign(c.state, { q: '', type: '', page: 1 });
        target.innerHTML = c.state.items.length ? indicatorTools(c.state) : '<p class="vtr-note">OTX returned no indicators for this pulse.</p>';
        if (c.state.items.length) drawRows(c);
        button.innerHTML = `${icon('close')} Hide Indicators`;
    }
    function addToCase({ run, p }) {
        const T = window.CaseTools, at = run.sources.get('alienvault')?.at;
        const snapshot = Object.fromEntries([['Pulse ID', p.id], ['Title', p.title], ['Author', p.author], ['TLP', p.tlp && p.tlp.toUpperCase()], ['Description', p.description], ['Created', p.created], ['Modified', p.modified], ['Adversary named by the author', p.adversary], ['Malware families named by the author', p.malware.join(', ')],
            ['ATT&CK techniques', p.attack.join(', ')], ['Tags', p.tags.join(', ')], ['References', p.references.join(', ')]].filter(([, v]) => v).map(([k, v]) => [k, String(v).slice(0, 1000)]));
        const items = run.type === 'keyword' ? [] : [T.iocItem(run.indicator, 'A new indicator starts with the assessment Unknown. An existing one is linked and keeps its assessment.')];
        T.addToCase({ open: items.length ? 'indicators' : 'evidence', items: [...items, T.evidenceItem({ kind: 'intelligence', title: `OTX pulse: ${p.title}`.slice(0, 300), source: 'AlienVault OTX', record_id: `otx:${p.id || p.title}`, url: pulseUrl(p.id), published_at: p.created, collected_at: at ? new Date(at).toISOString() : undefined, snapshot })],
            notice: ['amber', 'red'].includes(p.tlp) ? `This pulse is marked TLP:${p.tlp.toUpperCase()}. Check who may see the case.` : undefined });
    }
    document.addEventListener('click', event => {
        const b = event.target.closest?.('[data-otx]');
        if (!b) return;
        const act = b.dataset.otx;
        if (act === 'indicators') return loadIndicators(b);
        if (act === 'case') return addToCase(contextOf(b));
        if (act === 'page') { const box = b.closest('[data-otx-explorer]'); viewOf(runOf(b)).page = Number(b.dataset.page); drawList(b); box.scrollIntoView({ block: 'nearest' }); }
        if (act === 'rows') { const c = contextOf(b); c.state.page = Number(b.dataset.page); drawRows(c); }
    });
    document.addEventListener('input', event => {
        const t = event.target, d = t.dataset || {};
        if ('otxSearch' in d) { Object.assign(viewOf(runOf(t)), { q: t.value, page: 1 }); drawList(t); }
        if ('otxSort' in d) { Object.assign(viewOf(runOf(t)), { sort: t.value, page: 1 }); drawList(t); }
        if ('otxFilter' in d || 'otxType' in d) { const c = contextOf(t); Object.assign(c.state, 'otxFilter' in d ? { q: t.value } : { type: t.value }, { page: 1 }); drawRows(c); }
    });
    // A pulse is drawn when it is opened: large pulses make long documents.
    document.addEventListener('toggle', event => {
        const box = event.target;
        if (!box.matches?.('details[data-pulse]') || !box.open || box.lastElementChild.childElementCount) return;
        const { p, state } = contextOf(box);
        box.lastElementChild.innerHTML = pulseBody(p);
        // Indicators that are already here are shown at once. Others need a request, so they keep their button.
        const button = box.querySelector('[data-otx="indicators"]');
        if (button && (state || complete(p))) loadIndicators(button);
    }, true);

    window.IocOtx = { sections, pulsesOf, totalOf, analysisOf, reputationOf, geoOf };
})();

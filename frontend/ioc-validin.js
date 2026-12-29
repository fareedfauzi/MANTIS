/**
 * Validin results: reputation, DNS history and the records that an analyst loads. The shared table parts are in ioc-observations.js.
 * Filtering, sorting and pages work on loaded records. Only the Load buttons send a request, one for each click.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, icon = M.icon, { rows, more, copyBtn, list, plain, has, count } = window.IocVirusTotal.ui;
    const text = v => O.flat(v).slice(0, 1000), time = O.time, cell = v => esc(v) || O.muted('Not stated');
    const button = (act, label, attrs = '', symbol = '') => `<button type="button" class="sigma-btn-secondary hd-small" data-vld="${act}" ${attrs}>${symbol ? `${icon(symbol)} ` : ''}${esc(label)}</button>`;
    const isIp = v => /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || (/^[\da-f:.]+$/i.test(v) && v.split(':').length > 2), isName = v => /^(\*\.)?([\w-]+\.)+[a-z][\w-]+\.?$/i.test(v);
    const linked = v => isIp(text(v)) ? O.pivot(text(v), 'ip') : isName(text(v)) ? O.pivot(text(v), 'domain') : esc(text(v));

    // ---- Older lookups ----
    /** Older versions saved the answers of Validin next to a list in which every kind of record was called DNS. The records are sorted again here. */
    const NOT_DNS = /^(ctstream|crawlr|osint|registration|subdomains|domains|hostnames|ips)$/i;
    const iso = v => typeof v === 'number' ? (v > 0 ? new Date(v * 1000).toISOString().slice(0, 19) + 'Z' : '') : text(v);
    const dated = r => ({ ...r, first_seen: iso(r.first_seen), last_seen: iso(r.last_seen) });
    const header = v => { const line = (Array.isArray(v.banner_full) ? v.banner_full : text(v.banner).split(/\r?\n/)).map(String).find(l => /^server:/i.test(l)); return line ? line.slice(7).trim() : text(v.server); };
    function older(norm, data) {
        const answers = plain(data.data), records = (name, type) => list(plain(plain(answers[name]).records)[type]).map(plain), first = v => list(v).length ? v.map(iso) : v ? [iso(v)] : [];
        const dns = new Map();
        for (const raw of [...list(norm.dns), ...list(norm.certificates)]) {
            const r = dated(plain(raw)), key = [r.type, r.key, r.value].join('|');
            if (NOT_DNS.test(r.type) || /-/.test(r.type) || !r.value) continue;
            const known = dns.get(key);
            dns.set(key, known ? { ...known, first_seen: [known.first_seen, r.first_seen].filter(Boolean).sort()[0] || '', last_seen: [known.last_seen, r.last_seen].filter(Boolean).sort().pop() || '' } : r);
        }
        const registration = list(plain(plain(norm.registration).records).registration).length ? plain(norm.registration).records.registration : records('registration_history', 'registration');
        const all = [...dns.values()], seen = all.flatMap(r => [r.first_seen, r.last_seen]).filter(Boolean).sort(), sum = plain(norm.summary);
        return { ...norm, dns: all, reputation: plain(norm.reputation), context: [],
            certificates: records('certificates', 'ctstream').map(r => { const v = plain(r.value), d = plain(v.details); return dated({ ...r, value: '', subject: v.common_name, issuer: plain(v.issuer).CN || v.cert_issuer, sha256: d.fingerprint_sha256, sha1: d.fingerprint, valid_from: v.not_before, valid_to: v.not_after, logged_at: v.timestamp, names: list(d.domains) }); }),
            http_observations: records('crawl_history', 'crawlr').map(r => { const v = plain(r.value); return dated({ ...r, value: '', host: v.host, ip: v.ip, port: v.port, title: v.title, server: header(v), status: /HTTP\/\S+ (\d{3})/.exec(text(v.start_line) || text(v.response_line))?.[1], observed_at: v.time, body_hash: v.body_hash, header_hash: v.header_hash }); }),
            osint: records('osint_history', 'osint').map(r => dated({ ...r, source: r.value })), subdomains: records('subdomains', 'subdomains'),
            registrations: list(registration).map(plain).filter(r => r.found !== false).map(r => ({ domain: text(r.domain) || text(r.key), observed_at: iso(r.date), registrar: text(r.registrar), registered: first(r.registered), updated: first(r.updated), changed: first(r.changed), expires: first(r.expires), nameservers: list(r.nameservers), status: list(r.status) })),
            pivots: [...records('pivots', '')], summary: { ...sum, record_types: O.uniq(all.map(r => r.type)).sort(), first_seen: seen[0], last_seen: seen[seen.length - 1], ips: list(sum.ips).filter(v => isIp(v) && v !== data.indicator), domains: O.uniq([...list(sum.domains), ...list(sum.hostnames)]).filter(v => isName(v) && v !== data.indicator) } };
    }

    // ---- DNS records, local only ----
    const tables = new Map(), KEEP = 40;
    const remember = (map, key, value) => { map.delete(key); map.set(key, value); while (map.size > KEEP) map.delete(map.keys().next().value); return value; };
    const SORT = { last: ['Last seen, newest first', (a, b) => text(b.last_seen).localeCompare(text(a.last_seen))], first: ['First seen, oldest first', (a, b) => (text(a.first_seen) || '9').localeCompare(text(b.first_seen) || '9')], type: ['Type', (a, b) => text(a.type).localeCompare(text(b.type))],
        name: ['Name', (a, b) => text(a.key).localeCompare(text(b.key))], value: ['Value', (a, b) => text(a.value).localeCompare(text(b.value), undefined, { numeric: true })] };
    function dnsRows(state) {
        const words = state.search.trim().toLowerCase();
        const found = state.rows.filter(r => (!state.type || r.type === state.type) && (!words || `${r.key} ${r.value} ${r.type}`.toLowerCase().includes(words))).sort(SORT[state.sort][1]);
        const pages = Math.max(1, Math.ceil(found.length / state.size)); state.page = Math.min(Math.max(1, state.page), pages);
        const start = (state.page - 1) * state.size, shown = found.slice(start, start + state.size);
        const row = r => `<tr><td>${esc(text(r.type)) || O.muted('Not stated')}</td><td class="obx-host vtr-mono">${linked(r.key)}</td><td class="shx-wide vtr-mono">${linked(r.value)}${r.value ? ` ${copyBtn(text(r.value), 'value')}` : ''}${list(r.periods).length ? more(`${r.periods.length} periods`, `<ul class="vld-periods">${r.periods.map(p => `<li>${esc(time(p[0])) || 'Not stated'} to ${esc(time(p[1])) || 'not stated'}</li>`).join('')}</ul>`) : ''}</td>
            <td class="shx-time">${cell(time(r.first_seen))}</td><td class="shx-time">${cell(time(r.last_seen))}</td></tr>`;
        return `${shown.length ? window.IocVirusTotal.ui.table(['Type', 'Name', 'Value', 'First seen', 'Last seen'], shown.map(row).join('')) : O.note('No loaded record matches the filter.')}
            <div class="vld-pager"><span role="status">${found.length ? `${(start + 1).toLocaleString()} to ${(start + shown.length).toLocaleString()} of ${found.length.toLocaleString()}` : '0'} ${found.length === state.rows.length ? 'loaded records' : `matching records, ${state.rows.length.toLocaleString()} loaded`}</span>
                ${pages < 2 ? '' : `<span>${button('page', 'Previous', `data-step="-1"${state.page > 1 ? '' : ' disabled'}`)}<span>Page ${state.page} of ${pages}</span>${button('page', 'Next', `data-step="1"${state.page < pages ? '' : ' disabled'}`)}</span>`}</div>`;
    }
    function dnsTable(state, id) {
        const types = O.uniq(state.rows.map(r => r.type)).sort(), option = (value, label, on) => `<option value="${esc(value)}"${on ? ' selected' : ''}>${esc(label)}</option>`;
        return `<div data-vld-dns="${esc(id)}"><div class="vld-tools">
            <input type="search" class="hd-input" data-vld-field="search" placeholder="Filter loaded records" aria-label="Filter loaded DNS records" value="${esc(state.search)}">
            <select class="hd-input" data-vld-field="type" aria-label="Record type">${option('', 'All types', !state.type)}${types.map(t => option(t, `${t} (${state.rows.filter(r => r.type === t).length})`, t === state.type)).join('')}</select>
            <select class="hd-input" data-vld-field="sort" aria-label="Sort by">${Object.entries(SORT).map(([k, [label]]) => option(k, label, k === state.sort)).join('')}</select>
            <select class="hd-input" data-vld-field="size" aria-label="Records on each page">${[25, 50, 100].map(n => option(n, `${n} on each page`, n === state.size)).join('')}</select></div><div class="vld-rows">${dnsRows(state)}</div></div>`;
    }
    const redraw = (box, state) => { box.querySelector('.vld-rows').innerHTML = dnsRows(state); };
    const onField = event => {
        const field = event.target.dataset?.vldField, box = field && event.target.closest('[data-vld-dns]'), state = box && tables.get(box.dataset.vldDns);
        if (!state) return;
        state[field] = field === 'size' ? Number(event.target.value) : event.target.value; state.page = 1; redraw(box, state);
    };

    // ---- Sections ----
    const verdictBadge = rep => { const v = text(rep.verdict).toLowerCase(); return v ? M.badge({ malicious: 'high', suspicious: 'medium' }[v] || 'neutral', v.replace(/_/g, ' ').replace(/^./, c => c.toUpperCase()), 'As stated by Validin, not checked by MANTIS') : ''; };
    function annotations(items) {
        return O.folded(['Statement', 'Category', 'Source', 'Score'], items.map(plain).map(a => ({ ...a, custom: plain(a.custom) })), a => {
            const links = [...list(a.references), ...list(a.custom.references), a.custom.ext_url].filter(u => typeof u === 'string' && M.safeUrl(u));
            return `<tr><td class="shx-wide">${cell(text(a.title) || text(a.description))}${a.title && a.description ? `<small>${esc(text(a.description))}</small>` : ''}${a.value ? `<small>${esc(text(a.value))}</small>` : ''}${links.length ? more(count(links.length, 'reference'), O.uniq(links).map(u => `<a href="${esc(M.safeUrl(u))}" target="_blank" rel="noopener noreferrer">${esc(u)}</a>`).join('<br>')) : ''}</td>
                <td>${cell([text(a.category), text(a.risk_cat)].filter(Boolean).join(', '))}</td><td>${cell(text(a.source) || text(a.custom.source))}</td><td>${cell(has(a.score) ? `${a.score} of 10` : '')}</td></tr>`;
        }, 'statements');
    }
    /** Bands from the documentation of Validin. */
    const BAND = { malicious: 'Validin uses this verdict for scores from 6 to 10.', suspicious: 'Validin uses this verdict for scores above 3 and below 6.', low_risk: 'Validin uses this verdict for scores up to 3. It does not show that the indicator is harmless.', unknown: 'Validin has no verdict. This does not show that the indicator is harmless.' };
    /** Reputation, named threats and other statements, kept apart. A named threat is what a source wrote, never an attribution by MANTIS. */
    function threat(rep, indicator) {
        const said = list(rep.annotations).map(plain).map(a => { const c = plain(a.custom); return { ...a, threat_profile: a.threat_profile || /\/threats\/detailed\/([\w.-]+)/.exec(text(a.url))?.[1], source: a.source || c.source, references: a.references || [c.ext_url, ...list(c.references)] }; }), named = said.filter(a => a.threat_profile), others = said.filter(a => !a.threat_profile), badge = verdictBadge(rep), verdict = text(rep.verdict).toLowerCase();
        if (!said.length && !badge) return '';
        const scope = a => { const key = text(a.key); return !key ? '' : `<small>${key.toLowerCase() === indicator.toLowerCase() ? 'Stated for this indicator' : `Stated for ${esc(key)}, not for this indicator itself`}</small>`; };
        return `${rows([['Reputation by Validin', badge ? { html: badge } : 'Not stated'], ['Score', has(rep.score) ? `${rep.score} of 10` : 'Not stated'], ['Named threats', String(named.length)], ['Other statements', String(others.length)]])}${O.note(BAND[verdict] || 'Validin does not explain this verdict.')}
            ${named.length ? `<h5 class="shx-head">Threats named by sources</h5>${O.note('A source connected this indicator with these names. MANTIS has not checked it, and it is no confirmed attribution.')}${O.folded(['Name', 'Named by', 'Reported', 'Reference'], named, a => {
                const links = O.uniq(list(a.references).filter(u => M.safeUrl(u)));
                return `<tr><td class="shx-wide">${cell(text(a.title) || text(a.threat_profile))}${scope(a)}</td><td>${cell(text(a.source) || text(a.description))}</td><td class="shx-time">${cell(some(a.reported))}</td><td class="shx-wide">${links.map(u => `<a href="${esc(M.safeUrl(u))}" target="_blank" rel="noopener noreferrer">${esc(u)}</a>`).join('<br>') || O.muted('Not stated')}</td></tr>`;
            }, 'names')}` : ''}${others.length ? `<h5 class="shx-head">Other statements</h5>${annotations(others)}` : ''}`;
    }
    function names(label, items) {
        const all = O.uniq(list(items)), chips = part => part.map(v => `<li>${linked(v)}</li>`).join('');
        return !all.length ? '' : `<h5 class="shx-head">${label} (${all.length.toLocaleString()})</h5><ul class="lkx-names">${chips(all.slice(0, 12))}</ul>${all.length > 12 ? more(`Show the other ${all.length - 12}`, `<ul class="lkx-names">${chips(all.slice(12))}</ul>`) : ''}`;
    }
    function overview(data, norm) {
        const rep = plain(norm.reputation), sum = plain(norm.summary), issues = list(data.provider_errors), badge = verdictBadge(rep);
        return `${rows([['Indicator', data.indicator, true], ['Reputation by Validin', badge ? { html: `${badge}${has(rep.score) ? ` ${esc(String(rep.score))} of 10` : ''}` } : rep.score !== undefined ? `${rep.score} of 10` : 'Not stated'], ['First observed', time(sum.first_seen) || 'Not stated'], ['Last observed', time(sum.last_seen) || 'Not stated'],
            ['DNS record types', list(sum.record_types).filter(t => !NOT_DNS.test(t)).join(', ')], ['Loaded DNS records', list(norm.dns).length.toLocaleString()], ['Collected by MANTIS', O.collected(data)]])}
            ${O.note('Validin reports what it observed in the past. This does not show the current state, and an observation is not a sign of malicious use.')}
            ${issues.length ? O.note(`${count(issues.length, 'part')} of this lookup could not be loaded. See Provider Access & Errors.`) : ''}${data.unread ? O.note(`${count(data.unread, 'record')} could not be read and ${data.unread === 1 ? 'is' : 'are'} not shown.`) : ''}
            ${names('Associated IP addresses', sum.ips)}${names('Associated domains', sum.domains)}`;
    }
    function network(norm) {
        const known = list(norm.context).map(plain), nets = known.filter(c => c.asn || c.organization || c.cidr || c.country), said = known.filter(c => list(c.facts).length || list(c.annotations).length);
        const ptr = list(norm.ptr).map(plain).filter(p => p.hostname || p.value);
        return O.folded(['Indicator', 'ASN', 'Organization', 'Network', 'Country'], nets, c => `<tr><td class="obx-host vtr-mono">${linked(c.indicator)}</td><td>${O.pivot(text(c.asn), 'infra') || O.muted('Not stated')}</td><td class="shx-wide">${cell(text(c.organization))}</td><td class="vtr-mono">${cell(text(c.cidr))}</td><td>${M.country(text(c.country)) || cell('')}</td></tr>`, 'networks')
            + (said.length ? `<h5 class="shx-head">Annotations</h5>${O.folded(['Indicator', 'What Validin states'], said, c => `<tr><td class="obx-host vtr-mono">${linked(c.indicator)}</td><td class="shx-wide">${list(c.annotations).length ? esc(O.some(O.uniq(c.annotations.map(a => text(a.title) || text(a.description))), 6)) : ''}${more('Details', rows(list(c.facts).map(f => [text(f.name), text(f.value)])) + (list(c.annotations).length ? annotations(c.annotations) : ''))}</td></tr>`, 'indicators')}` : '')
            + (ptr.length ? `<h5 class="shx-head">Reverse DNS</h5>${O.folded(['Host name', 'First seen', 'Last seen'], ptr, p => `<tr><td class="shx-wide vtr-mono">${linked(p.hostname || p.value)}</td><td class="shx-time">${cell(time(iso(p.first_seen)))}</td><td class="shx-time">${cell(time(iso(p.last_seen)))}</td></tr>`, 'names')}` : '');
    }
    const some = v => O.some(list(v).map(t => text(time(t))), 4);
    const registrations = items => O.folded(['Observed', 'Registrar', 'Registered', 'Expires', 'Name servers'], [...items].sort((a, b) => text(b.observed_at).localeCompare(text(a.observed_at))), r => `<tr><td class="shx-time">${cell(time(r.observed_at))}</td>
        <td class="shx-wide">${cell(text(r.registrar))}${more('Details', rows([['Domain', text(r.domain), true], ['Updated', some(r.updated)], ['Changed', some(r.changed)], ['Status', list(r.status).map(text).join(', ')], ['Source', text(r.source)]]))}</td><td class="shx-time">${cell(some(r.registered))}</td><td class="shx-time">${cell(some(r.expires))}</td>
        <td class="vtr-mono">${list(r.nameservers).map(linked).join('<br>') || O.muted('Not stated')}</td></tr>`, 'observations');
    const certificates = items => O.folded(['Subject', 'Issuer', 'Valid', 'Observed'], items, c => `<tr><td class="shx-wide">${cell(text(c.subject) || text(c.key))}${more('Details', rows([['SHA-256', c.sha256 ? { html: `${esc(text(c.sha256))} ${copyBtn(text(c.sha256), 'SHA-256')}` } : '', true], ['SHA-1', c.sha1 ? { html: `${esc(text(c.sha1))} ${copyBtn(text(c.sha1), 'SHA-1')}` } : '', true], ['Found for', text(c.key), true], ['Names', list(c.names).length ? { html: list(c.names).map(linked).join(', ') } : '']]))}</td>
        <td>${cell(text(c.issuer))}</td><td class="shx-time">${esc(time(c.valid_from)) || 'Not stated'}<br>to ${esc(time(c.valid_to)) || 'not stated'}</td><td class="shx-time">${cell(time(c.logged_at) || time(c.last_seen))}</td></tr>`, 'certificates');
    const pages = items => O.folded(['Host', 'Status', 'Title', 'Server', 'Observed'], items, p => `<tr><td class="obx-host vtr-mono">${linked(p.host || p.key)}${p.ip && p.ip !== p.host ? `<small>${O.pivot(text(p.ip), 'ip')}</small>` : ''}${p.port ? `<small>Port ${esc(text(p.port))}</small>` : ''}</td><td>${cell(text(p.status))}</td>
        <td class="shx-wide">${cell(text(p.title))}${p.body_hash || p.header_hash ? more('Details', rows([['Page SHA-1', text(p.body_hash), true], ['Header hash', text(p.header_hash), true]])) : ''}</td><td>${cell(text(p.server))}</td><td class="shx-time">${cell(time(p.observed_at) || time(p.last_seen))}</td></tr>`, 'observations');
    const valueOf = r => /^(raw|hash|string|json)$/i.test(text(r.value_type)) || /^(CAA|TXT)$/i.test(text(r.type)) ? esc(text(r.value)) : linked(r.value);
    const simple = items => O.folded(['Type', 'Host', 'Value', 'Last seen'], items, r => `<tr><td>${esc(text(r.type).replace(/_/g, ' '))}</td><td class="obx-host vtr-mono">${linked(r.key)}</td><td class="shx-wide vtr-mono">${valueOf(r)}</td><td class="shx-time">${cell(time(r.last_seen))}</td></tr>`, 'records');
    const sources = items => O.folded(['Source', 'Categories', 'First seen', 'Last seen'], items, r => `<tr><td class="shx-wide">${M.safeUrl(r.url) ? `<a href="${esc(M.safeUrl(r.url))}" target="_blank" rel="noopener noreferrer">${cell(text(r.source))}</a>` : cell(text(r.source))}</td><td>${esc(list(r.tags).map(text).join(', '))}</td><td class="shx-time">${cell(time(r.first_seen))}</td><td class="shx-time">${cell(time(r.last_seen))}</td></tr>`, 'sources');

    // ---- Records that an analyst loads ----
    const KIND = { 'dns-history': ['Load More DNS Records', n => n.dns], 'registration-history': ['Load Registration History', n => n.registrations, registrations], certificates: ['Load Certificates', n => n.certificates, certificates], 'crawl-history': ['Load HTTP Observations', n => n.http_observations, pages],
        'dns-extra': ['Load Other DNS Records', n => n.dns, items => simple(items)], subdomains: ['Load Subdomains', n => n.subdomains, items => `<ul class="lkx-names">${items.slice(0, 200).map(s => `<li>${linked(s.value)}</li>`).join('')}</ul>${items.length > 200 ? more(`Show the other ${items.length - 200}`, `<ul class="lkx-names">${items.slice(200).map(s => `<li>${linked(s.value)}</li>`).join('')}</ul>`) : ''}`],
        ptr: ['Load Reverse DNS', n => n.dns, items => simple(items)], 'osint-history': ['Load Source Lists', n => n.osint, sources], pivots: ['Load Shared Page Values', n => n.pivots, items => simple(items) + O.note('These values were seen on the pages of this host. A shared value does not show that two hosts have the same owner.')] };
    const loaded = new Map(), loading = new Set();
    function answer(kind, data) {
        if (data.error) return window.IocSilentPush.errors([data], 'Validin');
        const [, pick, show] = KIND[kind], items = list(pick(plain(data.normalized)));
        if (!items.length) return O.note('Validin has no such records for this indicator.');
        const state = `${count(items.length, 'record')} loaded, collected ${O.collected(data)}.${data.limited ? ' Validin holds more records than it sent.' : ''}`;
        return `<h5 class="shx-head">${esc(KIND[kind][0].replace(/^Load /, ''))}</h5>${O.note(esc(state))}${kind === 'dns-history' ? '' : show(items)}`;
    }
    /** A button with the number of requests, or what it loaded. */
    function slot(kind, indicator, extra = '') {
        const key = `${indicator}|${kind}`, known = loaded.get(key), busy = loading.has(key), failed = known?.error;
        return `<div class="vld-slot" data-vld-slot="${esc(key)}">${known ? answer(kind, known) : extra}${!known || failed ? `<div class="ghx-actions">${button('load', failed ? 'Try Again' : KIND[kind][0], `data-kind="${kind}" data-indicator="${esc(indicator)}"${busy ? ' disabled' : ''}`, busy ? '' : 'download')}<span class="vtr-muted" role="status">${busy ? 'Loading...' : ''}</span></div>` : ''}</div>`;
    }
    async function load(target) {
        const { kind, indicator } = target.dataset, key = `${indicator}|${kind}`, redrawAll = () => document.querySelectorAll('[data-vld-slot]').forEach(box => { if (box.dataset.vldSlot === key) box.outerHTML = slot(kind, indicator); });
        if (loading.has(key) || !KIND[kind]) return;
        loading.add(key); loaded.delete(key); redrawAll();
        let result;
        try {
            const response = await fetch(`${API_BASE}/api/validin-lazy`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kind, indicator, validin_key: localStorage.getItem('ioc_validin_key') || '' }) });
            result = await response.json();
            if (!response.ok) result = { error: `Validin records could not be loaded. ${typeof result.detail === 'string' ? result.detail : ''}`.trim() };
        } catch { result = { error: 'Validin records could not be loaded, because MANTIS did not answer.' }; }
        loading.delete(key); remember(loaded, key, result);
        if (kind === 'dns-history' && !result.error) {
            const rowsNow = list(plain(result.normalized).dns);
            document.querySelectorAll('[data-vld-dns]').forEach(box => {
                const state = tables.get(box.dataset.vldDns);
                if (state?.indicator === indicator && rowsNow.length >= state.rows.length) { Object.assign(state, { rows: rowsNow, page: 1 }); box.outerHTML = dnsTable(state, box.dataset.vldDns); }
            });
        }
        redrawAll();
    }
    document.addEventListener('click', event => {
        const target = event.target.closest?.('[data-vld]');
        if (!target) return;
        if (target.dataset.vld === 'load') return void load(target);
        const box = target.closest('[data-vld-dns]'), state = box && tables.get(box.dataset.vldDns);
        if (state) { state.page += Number(target.dataset.step); redraw(box, state); }
    });
    document.addEventListener('input', onField);

    function sections(data) {
        const source = plain(data), saved = plain(source.normalized), issues = list(source.provider_errors), errors = window.IocSilentPush.errors;
        const wrap = parts => parts.filter(([, , body]) => body.trim()).map(([name, symbol, body]) => ({ title: name, icon: symbol, html: `<div class="vtr shx obx" data-ai-withheld>${body}</div>` }));
        if (source.error) return wrap([['Provider Access & Errors', 'warning', errors([source], 'Validin')]]);
        const legacy = !('context' in saved) && Object.keys(saved).length > 0, norm = legacy ? older(saved, source) : saved, indicator = text(source.indicator);
        const filled = ['dns', 'certificates', 'http_observations', 'registrations', 'osint', 'subdomains', 'pivots', 'context'].some(k => list(norm[k]).length) || text(plain(norm.reputation).verdict).replace('unknown', '') || list(plain(norm.reputation).annotations).length;
        const can = kind => ['domain', 'ip'].includes(source.kind) && (legacy ? true : list(source.lazy_available).includes(kind)) && (source.kind === 'domain' ? kind !== 'ptr' : !['certificates', 'registration-history', 'subdomains'].includes(kind));
        if (!filled && !issues.length) return [];
        const part = (kind, items, show) => { if (list(items).length) return show(items); if (can(kind)) further.push(kind); return ''; };
        const further = [];
        const id = `${indicator}|${source.kind}|${source.collected_at || ''}`, extraDns = can('dns-history') && (source.limited || legacy);
        let dns = '';
        if (list(norm.dns).length) {
            const more = loaded.get(`${indicator}|dns-history`), all = list(plain(more?.normalized).dns), found = all.length > norm.dns.length ? all : norm.dns;
            const state = tables.get(id) || { search: '', type: '', sort: 'last', size: 25, page: 1 };
            dns = dnsTable(remember(tables, id, Object.assign(state, { rows: found, indicator })), id) + (extraDns ? slot('dns-history', indicator, O.note('Validin holds more DNS records than this lookup loaded.')) : '');
        } else if (!issues.some(i => /dns.history/.test(plain(i).section || ''))) dns = O.note('Validin has no DNS records for this indicator.');
        const other = [['Subdomains', 'subdomains', norm.subdomains], ['Other DNS records', 'dns-extra', []], ['Reverse DNS', 'ptr', []], ['Source lists', 'osint-history', norm.osint], ['Shared page values', 'pivots', norm.pivots]]
            .map(([label, kind, items]) => [label, part(kind, items, KIND[kind][2])]).filter(([, body]) => body).map(([label, body]) => `<h5 class="shx-head">${label}</h5>${body}`).join('');
        return wrap([['Overview', 'public', overview(source, norm)], ['Threat Context', 'shield', threat(plain(norm.reputation), indicator)], ['DNS Records', 'dns', dns], ['Network & Organization', 'hub', network(norm)], ['Registration History', 'description', part('registration-history', norm.registrations, registrations)], ['Certificate History', 'verified_user', part('certificates', norm.certificates, certificates)],
            ['HTTP Observations', 'language', part('crawl-history', norm.http_observations, pages)], ['Additional Information', 'history', other],
            ['More from Validin', 'download', further.length ? O.note('These datasets are not part of the lookup. Each button sends one request to Validin.') + `<div class="vld-group">${further.map(kind => slot(kind, indicator)).join('')}</div>` : ''], ['Provider Access & Errors', 'warning', errors(issues, 'Validin')]]);
    }
    window.IocValidin = { sections };
})();

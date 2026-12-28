/**
 * crt.sh results: certificates in Certificate Transparency logs. Shared parts are in ioc-observations.js.
 * Everything shown is already loaded. A certificate shows that a name was used, not that a host is active.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, list, plain, count } = window.IocVirusTotal.ui;
    const { cell, copied, note, time, grid, uniq, wrap, bars, folded, pivot, some } = O, text = (v, limit = 300) => O.flat(v).replace(/\s+/g, ' ').slice(0, limit), day = v => /^\d{4}-\d\d-\d\d/.exec(text(v))?.[0] || '';
    const dn = (name, part) => { const m = new RegExp(`(?:^|,\\s*)${part}=(?:"([^"]*)"|([^,]*))`).exec(name); return m ? (m[1] || m[2] || '').trim() : ''; };
    /** crt.sh states times in UTC without a zone. */
    const utc = v => /T\d\d:\d\d(:\d\d)?$/.test(text(v)) ? `${text(v)}Z` : text(v), now = () => new Date().toISOString().slice(0, 19);
    const LABEL = { within: 'Within date window', expired: 'Expired', future: 'Not valid yet', unknown: 'Not stated' };
    function read(row) {
        const c = plain(row), issuer = text(c.issuer, 400), from = text(c.not_before), to = text(c.not_after), today = now();
        return { id: /^\d+$/.test(text(c.certificate_id)) ? text(c.certificate_id) : '', entries: list(c.entry_ids).map(v => text(v)).filter(v => /^\d+$/.test(v)), cn: text(c.common_name, 253), names: uniq(list(c.san).map(v => text(v, 253)).filter(v => v && !v.includes('@'))), issuer, org: text(c.issuer_org) || dn(issuer, 'O') || issuer || 'Not stated', ca: text(c.issuer_cn) || dn(issuer, 'CN'), serial: text(c.serial_number, 80), logged: text(c.logged_at), from, to, state: !to || !from ? 'unknown' : to < today ? 'expired' : from > today ? 'future' : 'within' };
    }
    /** Lookups saved before still hold a certificate and its precertificate as two records. */
    function join(items) {
        const found = new Map();
        items.forEach((c, i) => { const key = c.serial ? `${c.issuer}|${c.serial}` : c.id || `n${i}`, known = found.get(key); if (!known) found.set(key, { ...c }); else { known.names = uniq([...known.names, ...c.names]); known.entries = uniq([...known.entries, known.id, c.id, ...c.entries].filter(Boolean)); } });
        return [...found.values()].sort((a, b) => b.from.localeCompare(a.from));
    }
    const link = id => `<a class="tgm-link" href="https://crt.sh/?id=${id}" target="_blank" rel="noopener noreferrer">${id}</a>`;
    const detail = c => rows([['Common name', c.cn], ['Issuer', c.issuer], ['Serial number', copied(c.serial, 'serial number'), true], ['crt.sh entries', { html: uniq([c.id, ...c.entries].filter(Boolean)).map(link).join(', ') }], ['Added to a log', time(utc(c.logged))], ['Valid from', time(utc(c.from))], ['Valid to', time(utc(c.to))], ['Matching names', c.names.join(', ')]]);
    const mode = items => { const years = new Map(); const byMonth = new Set(items.map(c => c.from.slice(0, 7)).filter(Boolean)).size <= 36; items.forEach(c => { const k = c.from.slice(0, byMonth ? 7 : 4); if (k) years.set(k, (years.get(k) || 0) + 1); }); return { byMonth, entries: [...years].sort(([a], [b]) => a.localeCompare(b)).map(([value, n]) => ({ value, label: value, count: n })) }; };
    function certificates(id, items) {
        return grid(id, items, { heads: ['Valid from', 'Common name', 'Names', 'Issuer', 'Valid to', 'Dates'], many: 'certificates', always: true, detail, date: c => day(c.from), text: c => [c.cn, ...c.names, c.issuer, c.serial, c.id].join(' '),
            filters: [{ key: 'org', label: 'Issuers', of: c => c.org }, { key: 'state', label: 'Date states', of: c => LABEL[c.state] }, { key: 'when', label: 'Periods', of: c => c.from.slice(0, mode(items).byMonth ? 7 : 4) || 'Not stated' }],
            sort: { newest: ['Newest first', (a, b) => b.from.localeCompare(a.from)], oldest: ['Oldest first', (a, b) => a.from.localeCompare(b.from)], expiry: ['Latest expiry', (a, b) => b.to.localeCompare(a.to)], name: ['Common name', (a, b) => a.cn.localeCompare(b.cn)] },
            row: (c, toggle) => `<tr><td class="cap-time">${toggle}${cell(day(c.from))}</td><td class="shx-wide vtr-mono">${cell(c.cn)}</td><td class="shx-wide">${count(c.names.length, 'name')}<small class="vtr-mono">${esc(some(c.names, 2))}</small></td><td class="shx-wide">${esc(c.org)}${c.ca && c.ca !== c.org ? `<small>${esc(c.ca)}</small>` : ''}</td><td class="shx-time">${cell(day(c.to))}</td><td>${LABEL[c.state]}</td></tr>` });
    }
    function sections(source) {
        const d = plain(source), items = join(list(d.certificates).map(read));
        if (!items.length) return d.error || d.provider_unavailable ? wrap([['Provider Access & Errors', 'warning', window.IocSilentPush.errors([d.error ? d : { error: `crt.sh did not answer. ${text(d.note)}` }], 'crt.sh')]]) : [];
        const id = `crtsh|${text(d.domain)}|${text(d.collected_at)}`, issuers = new Map(), names = new Map(), chart = mode(items), failed = list(d.errors).map(plain).filter(e => e.error), total = Number(d.count) || items.length;
        items.forEach(c => { const g = issuers.get(c.org) || { org: c.org, cas: new Set(), n: 0, from: '', to: '' }; g.n += 1; if (c.ca) g.cas.add(c.ca); if (c.from && (!g.from || c.from < g.from)) g.from = c.from; if (c.from > g.to) g.to = c.from; issuers.set(c.org, g); uniq([...c.names, c.cn]).filter(n => /^(\*\.)?([\w-]+\.)+[\w-]+$/.test(n)).forEach(n => { const k = names.get(n) || { name: n, n: 0, from: c.from, to: c.from }; k.n += 1; if (c.from < k.from) k.from = c.from; if (c.from > k.to) k.to = c.from; names.set(n, k); }); });
        const months = uniq(items.map(c => day(c.from)).filter(Boolean)).sort();
        return wrap([
            ['Overview', 'verified_user', rows([['Unique certificates', `${d.count_is_minimum ? 'At least ' : ''}${total.toLocaleString()}`], ['Loaded certificates', items.length.toLocaleString()], ['Records of crt.sh', d.records ? Number(d.records).toLocaleString() : ''], ['Issuers', issuers.size.toLocaleString()], ['Within their dates', items.filter(c => c.state === 'within').length.toLocaleString()], ['Issued', months.length ? uniq([months[0], months[months.length - 1]]).join(' to ') : ''], ['Collected by MANTIS', d.collected_at ? O.collected(d) : 'Not recorded']])
                + (total > items.length ? note(`Only the newest ${items.length} certificates were loaded. Everything below counts these.`) : '') + failed.map(e => note(`${esc(text(e.section))} are missing. ${esc(text(e.error))}`)).join('') + note('A certificate shows that somebody asked for these names. It does not show an active host, its owner or malicious use.')],
            ['Certificate Timeline', 'timeline', bars(`Loaded certificates by ${chart.byMonth ? 'month' : 'year'} of issue`, 'when', chart.entries, {}, 'certificates').replace(/data-obs-set=/g, `data-obs-for="${esc(id)}" data-obs-set=`)],
            ['Certificate Records', 'workspace_premium', certificates(id, items) + note('The date state compares only the dates of the certificate with today. Whether it is installed, trusted or revoked was not checked.')],
            ['Certificate Issuers', 'account_balance', folded(['Issuer', 'Certificates', 'First issue', 'Last issue'], [...issuers.values()].sort((a, b) => b.n - a.n), g => `<tr><td class="shx-wide">${esc(g.org)}${g.cas.size ? `<small>${esc(some([...g.cas], 4))}</small>` : ''}</td><td>${g.n}</td><td class="shx-time">${cell(day(g.from))}</td><td class="shx-time">${cell(day(g.to))}</td></tr>`, 'issuers')],
            ['Previously Observed Domain Names', 'dns', !names.size ? '' : grid(`${id}|names`, [...names.values()], { heads: ['Name', 'Certificates', 'First issue', 'Last issue'], many: 'names', text: n => n.name, filters: [{ key: 'kind', label: 'Kinds', of: n => n.name.startsWith('*.') ? 'Wildcard' : 'Host name' }], sort: { newest: ['Last issue first', (a, b) => b.to.localeCompare(a.to)], az: ['Name', (a, b) => a.name.localeCompare(b.name)], most: ['Most certificates', (a, b) => b.n - a.n] }, row: n => `<tr><td class="shx-wide vtr-mono">${n.name.startsWith('*.') ? esc(n.name) : pivot(n.name, 'domain')}</td><td>${n.n}</td><td class="shx-time">${cell(day(n.from))}</td><td class="shx-time">${cell(day(n.to))}</td></tr>` })],
            ['Source Coverage & Limitations', 'info', note('Source: <a class="tgm-link" href="https://crt.sh/" target="_blank" rel="noopener noreferrer">crt.sh</a>, a public search over Certificate Transparency logs. It lists the names that match the search, so a certificate can hold more.') + note('crt.sh publishes no terms for AI services or for passing data on, so MANTIS leaves these records out of AI requests and exports.')]]);
    }
    window.IocCrtsh = { sections };
})();

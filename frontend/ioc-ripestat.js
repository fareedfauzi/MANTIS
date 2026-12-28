/**
 * RIPEstat results: routing and registration of an address or an AS number. Shared parts are in ioc-observations.js.
 * Everything shown is already loaded. Routing and registration say nothing about reputation.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, more, table, list, plain, count } = window.IocVirusTotal.ui;
    const { cell, note, muted, time, grid, uniq, wrap, pivot } = O, text = (v, limit = 300) => O.flat(v).replace(/\s+/g, ' ').slice(0, limit), day = v => /^\d{4}-\d\d-\d\d/.exec(text(v))?.[0] || '', html = value => value ? { html: value } : '';
    const asn = v => { const m = /^(?:AS)?0*(\d{1,10})$/i.exec(text(v)); return m ? `AS${m[1]}` : ''; };
    const PERSONAL = /^(person|role|address|phone|fax|e-?mail|abuse-mailbox|notify|.*(phone|email|handle)$|admin-c|tech-c|abuse-c|nic-hdl.*|mnt-.*|upd-to|custname|street|remarks?|comment)/i;
    /** A registration as pairs. Old lookups hold it as one object. */
    const record = r => (Array.isArray(r) ? r.map(plain).map(f => [text(f.key, 60), text(f.value)]) : Object.entries(plain(r)).map(([k, v]) => [k, text(v)])).filter(([k, v]) => k && v && !PERSONAL.test(k)).map(([k, v]) => [k, v.replace(/[\w.+-]+@[\w.-]+/g, '[removed]')]);
    const LABEL = { inetnum: 'Range', inet6num: 'Range', netrange: 'Range', cidr: 'Network', netname: 'Network name', nethandle: 'Handle', descr: 'Description', country: 'Country', org: 'Organization ID', 'org-name': 'Organization', orgname: 'Organization', organisation: 'Organization', organization: 'Organization', status: 'Status', nettype: 'Status', source: 'Registry', created: 'Created', regdate: 'Created', 'last-modified': 'Changed', updated: 'Changed', 'aut-num': 'AS number', asnumber: 'AS number', 'as-name': 'AS name', asname: 'AS name', route: 'Route', route6: 'Route', origin: 'Origin', originas: 'Origin', parent: 'Part of' };
    const NAMES = ['Organization', 'Network name', 'AS name', 'Description'];
    /** Each registration is one block of facts under the name it registers. */
    function registration(records) {
        return records.map(pairs => { const map = new Map(); pairs.forEach(([k, v]) => { const label = LABEL[k.toLowerCase()] || k; map.set(label, uniq([...(map.get(label) || []), v])); }); return map; })
            .map((map, at) => {
                const [title] = NAMES.map(k => map.get(k)?.[0]).filter(Boolean), facts = rows([...map].map(([k, v]) => [k, { html: v.map(x => /^(Created|Changed)$/.test(k) ? esc(time(x) || x) : esc(x)).join('<br>') }]));
                return records.length < 2 ? facts : at < 3 ? `<h4>${esc(title || `Registration ${at + 1}`)}</h4>${facts}` : more(title || `Registration ${at + 1}`, facts);
            }).join('');
    }
    const holds = (prefix, ip) => { const p = v => v.split('.').reduce((n, x) => n * 256 + Number(x), 0), [net, size] = prefix.split('/'); return /^[\d.]+$/.test(ip) && /^[\d.]+$/.test(net) && Math.floor(p(ip) / 2 ** (32 - size)) === Math.floor(p(net) / 2 ** (32 - size)); };
    function prefixes(id, items, d, cover) {
        const total = Number(cover.prefixes_total) || items.length, ip = text(d.ip), window = plain(cover.window), dated = items.some(p => p.first);
        return grid(id, items, { heads: ['Prefix', 'Version', ...(dated ? ['First seen', 'Last seen', 'Periods'] : [])], many: 'prefixes', always: true, text: p => p.prefix, filters: [{ key: 'version', label: 'IP versions', of: p => `IPv${p.version}` }, ...(ip.includes('.') ? [{ key: 'holds', label: 'All prefixes', of: p => holds(p.prefix, ip) ? 'Hold the queried address' : 'Other prefixes' }] : [])],
            sort: { order: ['Address order', (a, b) => a.at - b.at], newest: ['First seen, newest first', (a, b) => b.first.localeCompare(a.first)], large: ['Largest first', (a, b) => a.version - b.version || Number(a.prefix.split('/')[1]) - Number(b.prefix.split('/')[1])] },
            detail: dated ? p => table(['Announced from', 'Announced to'], p.periods.map(t => `<tr><td class="shx-time">${cell(time(plain(t).from))}</td><td class="shx-time">${cell(time(plain(t).to))}</td></tr>`).join('')) + (p.count > p.periods.length ? note(`The first ${p.periods.length} of ${p.count} periods.`) : '') : undefined,
            row: (p, toggle) => `<tr><td class="cap-time vtr-mono">${dated ? toggle : ''}${esc(p.prefix)}</td><td>IPv${p.version}</td>${dated ? `<td class="shx-time">${cell(time(p.first))}</td><td class="shx-time">${cell(time(p.last))}</td><td>${p.count || muted('Not stated')}</td>` : ''}</tr>` })
            + note(`${total > items.length ? `${items.length.toLocaleString()} of ${total.toLocaleString()} prefixes were loaded. ` : ''}${window.from ? `RIPEstat looked at ${esc(day(window.from))} to ${esc(day(window.to))}. A prefix can have been announced before.` : 'The saved lookup does not say when the prefixes were announced, and an older version of MANTIS kept only the first 20.'}`);
    }
    function history(items, cover) {
        const w = plain(cover.window), from = Date.parse(w.from), span = Date.parse(w.to) - from, changed = items.filter(p => p.periods.length && (p.count > 1 || Date.parse(p.first) > from + 36e5 * 12 || Date.parse(p.last) < from + span - 36e5 * 12));
        if (!(span > 0) || !items.some(p => p.periods.length)) return '';
        const bar = t => { const a = Math.max(0, (Date.parse(plain(t).from) - from) / span * 100), b = Math.min(100, (Date.parse(plain(t).to) - from) / span * 100); return `<i style="left:${a.toFixed(1)}%;width:${Math.max(1, b - a).toFixed(1)}%"></i>`; };
        return !changed.length ? note(`All ${items.length.toLocaleString()} loaded prefixes were announced during the whole period.`) : O.folded(['Prefix', 'Announced', 'Periods'], changed, p => `<tr><td class="vtr-mono">${esc(p.prefix)}</td><td class="net-span"><span class="net-track">${p.periods.map(bar).join('')}</span></td><td>${p.count}</td></tr>`, 'prefixes') + note(`${count(changed.length, 'loaded prefix').replace('prefixs', 'prefixes')} ${changed.length === 1 ? 'was' : 'were'} not announced during the whole period. The bars run from ${esc(day(w.from))} to ${esc(day(w.to))}.`);
    }
    function sections(source) {
        const d = plain(source), ov = plain(d.asn_overview), cover = plain(d.coverage), failed = list(d.errors).map(e => typeof e === 'string' ? { section: '', error: e } : plain(e)).filter(e => e.error);
        const asns = uniq(list(d.asns).map(asn).filter(Boolean)), records = list(d.whois).map(record).filter(r => r.length), irr = list(d.irr_records).map(record).filter(r => r.length);
        const items = list(d.announced_prefixes).map((p, at) => { const r = typeof p === 'string' ? { prefix: p } : plain(p), prefix = text(r.prefix, 60); return { at, prefix, version: prefix.includes(':') ? 6 : 4, first: text(r.first_seen), last: text(r.last_seen), periods: list(r.periods), count: Number(r.period_count) || list(r.periods).length }; }).filter(p => p.prefix);
        if (!d.prefix && !items.length && !records.length && !irr.length && !ov.holder && d.routed === undefined) return d.error || failed.length ? wrap([['Provider Access & Errors', 'warning', window.IocSilentPush.errors(d.error ? [d] : failed.slice(0, 1), 'RIPEstat')]]) : [];
        const byIp = !!d.ip, missing = name => failed.some(e => e.section === name), id = `ripe|${text(d.ip || d.asn)}|${text(d.collected_at)}`, block = plain(ov.block), first = asn(ov.asn) || asns[0] || '';
        const routed = d.routed === true || (d.routed === undefined && !!d.prefix) ? 'Yes' : d.routed === false ? 'No, not seen in the global routing table' : 'Unknown';
        const total = Number(cover.prefixes_total) || items.length, named = a => `${pivot(a, 'infra')}${a === first && ov.holder ? ` ${esc(text(ov.holder))}` : a === first && missing('AS overview') ? ` ${muted('Holder could not be loaded')}` : ''}`;
        const get = (r, ...k) => uniq(r.filter(([n]) => k.includes(n.toLowerCase())).map(([, v]) => v)).join(', '), registered = records.map(r => get(r, 'country')).find(Boolean);
        const objects = irr.length ? table(['Route', 'Origin', 'Registry', 'Description'], irr.slice(0, 10).map(object).join('')) + (irr.length > 10 ? more(`Show the other ${irr.length - 10}`, table(['Route', 'Origin', 'Registry', 'Description'], irr.slice(10).map(object).join(''))) : '') + note('A route object says which network may announce a prefix. It is entered by hand and can be out of date.') : '';
        function object(r) { const as = asn(get(r, 'origin')); return `<tr><td class="vtr-mono">${cell(get(r, 'route', 'route6'))}</td><td class="vtr-mono">${as ? pivot(as, 'infra') : cell(get(r, 'origin'))}</td><td>${cell(get(r, 'source'))}</td><td class="shx-wide">${cell(get(r, 'descr'))}</td></tr>`; }
        const operator = first ? rows([['AS number', { html: pivot(first, 'infra') }], ['Holder', text(ov.holder) || (missing('AS overview') ? 'Could not be loaded' : 'Not loaded')], ['Announces prefixes', typeof ov.announced === 'boolean' ? ov.announced ? 'Yes' : 'No' : ''], ['Number block', [text(block.resource), text(block.desc)].filter(Boolean).join(', ')], ['Announced prefixes', items.length ? total.toLocaleString() : missing('Announced prefixes') ? 'Could not be loaded' : '']]) : '';
        const announced = items.length ? prefixes(`${id}|prefixes`, items, d, cover) : '', changes = history(items, cover), several = asns.length > 1 ? note(`${asns.length} networks announce this prefix. MANTIS loads the holder and the prefixes of the first one only.`) : '';
        const notes = failed.map(e => note(`${e.section ? `${esc(text(e.section))} could not be loaded. ` : ''}${esc(text(e.error))}`)).join('') + note('Routing and registration describe a network. They are no statement about its reputation.');
        return wrap([
            byIp ? ['Overview', 'lan', rows([['Address', text(d.ip), true], ['Announced as part of', text(d.prefix), true], ['Announced by', asns.length ? { html: asns.map(named).join('<br>') } : ''], ['Publicly routed', routed], ['Route origin check (RPKI)', 'Not checked'], ['Country in the registration', registered], ['Registry', list(d.authorities).map(v => text(v, 30).toUpperCase()).join(', ')], ['Collected by MANTIS', d.collected_at ? O.collected(d) : 'Not recorded']]) + several + notes]
                : ['Overview', 'lan', operator + rows([['Registry', list(d.authorities).map(v => text(v, 30).toUpperCase()).join(', ')], ['Collected by MANTIS', d.collected_at ? O.collected(d) : 'Not recorded']]) + notes],
            ['Address Registration', 'badge', records.length ? registration(records) + (cover.records_omitted ? note(`${count(cover.records_omitted, 'record')} of persons or beyond the display limit ${cover.records_omitted === 1 ? 'was' : 'were'} left out.`) : '') + note('Contact data of persons is left out. The country is the one in the registration, not the place of a host.') : ''],
            ['Route Objects', 'hub', objects],
            // What follows is about the whole network. For an address it is context, so it is named that way and its long lists are closed.
            ...(byIp ? [[`Network Context of ${first || 'the Prefix'}`, 'account_tree', operator && operator + (announced ? more(`Prefixes that ${first} announces`, announced, total.toLocaleString()) : '') + (changes ? more('Changes of these announcements', changes) : '') + note(`This describes all addresses of ${esc(first)}, not the searched address.`)]]
                : [['Announced Prefixes', 'account_tree', announced], ['Routing History', 'timeline', changes]]),
            ['Source Coverage & Limitations', 'info', note('Source: <a class="tgm-link" href="https://stat.ripe.net/" target="_blank" rel="noopener noreferrer">RIPEstat</a> of the RIPE NCC.') + note('Its <a class="tgm-link" href="https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions" target="_blank" rel="noopener noreferrer">terms</a> forbid passing the data on, and commercial use needs permission. MANTIS leaves these records out of AI requests and exports.')]]);
    }
    window.IocRipestat = { sections };
})();

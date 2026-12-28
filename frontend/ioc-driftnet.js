/**
 * Driftnet results: DNS, scans, registrations and certificates. Shared parts are in ioc-observations.js.
 * Only the buttons for further datasets send a request, one for each click.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, more, list, plain, has, count, copyBtn } = window.IocVirusTotal.ui;
    const { linked, cell, copied, note, muted, time, grid, uniq } = O, text = v => O.flat(v).slice(0, 2000), NAME = 'Driftnet';
    const by = pick => (a, b) => text(pick(a)).localeCompare(text(pick(b)), undefined, { numeric: true }), newest = pick => (a, b) => text(pick(b)).localeCompare(text(pick(a)));

    // ---- Older lookups ----
    /** The DNS reports of older lookups are saved as Driftnet sent them. The context of an item says which record it belongs to. */
    function olderDns(raw) {
        return list(plain(raw).results).map(plain).flatMap(report => {
            const items = list(report.items).map(plain), name = text(items.find(i => i.type === 'host' && !i.context)?.value), kind = c => (/^dns-(\w+)$/.exec(text(c)) || [])[1]?.toUpperCase();
            return items.filter(i => kind(i.context) && !/preference/.test(i.type)).map(i => ({ type: kind(i.context) === 'A' && /:/.test(text(i.value)) ? 'AAAA' : kind(i.context), name, value: text(i.value), date: text(report.date) }));
        });
    }
    function olderRow(r) {
        const cert = Object.fromEntries(list(r.certificates).map(plain).map(c => [c.field, text(c.value)]));
        return { ...r, content_sha1: list(r.body_hashes), ...(Object.keys(cert).length ? { certificate: cert } : {}) };
    }
    /** Registrations of older lookups can hold contacts of people. Only the listed fields are read. */
    function olderRegistration(raw, type) {
        const w = plain(raw), net = plain(w.net), org = plain(w.org), as = plain(w.as), owner = plain(w.registrant), d = plain(w.domain), first = (...values) => values.map(text).find(Boolean) || '';
        const out = type === 'domain' ? { type, domain: first(d.name, typeof w.domain === 'string' ? w.domain : ''), registrar: first(d.registrar_name, w.registrar), created: first(d.created, w.created), updated: first(d.updated, w.updated), expires: first(d.expires, w.expires), nameservers: uniq(first(d.nameservers, w.nameservers).split(/[,\s]+/)), status: uniq(first(d.status, w.status).split(/,\s*/)), organization: first(owner.organization) }
            : { type, asn: first(as.as_number, w.as_number, w.asn), as_name: first(as.as_name), organization: first(org.name), network_name: first(net.net_name, w.name), cidr: first(as.cidr, net.cidr, w.cidr, w.route), registry: first(as.registry, net.registry, w.registry), country: first(org.country, w.country), created: first(as.created, net.created, w.created), updated: first(as.last_modified, net.last_modified, w.updated) };
        return Object.entries(out).some(([k, v]) => !['type', 'domain'].includes(k) && v.length) ? [out] : [];
    }
    function read(data) {
        const norm = plain(data.normalized), raw = plain(data.data);
        if (!('kind' in norm)) {
            const parts = 'results' in norm || 'dns' in norm && Array.isArray(norm.dns) ? [norm] : Object.values(norm).map(plain), of = key => parts.flatMap(p => list(p[key]).map(plain));
            return { services: of('results'), dns: of('dns'), registrations: of('registrations'), ports: of('ports'), partial: parts.filter(p => Number(plain(p.meta).pages) > 1) };
        }
        const scans = ['protocol_scans', 'domain_scans', 'ct_log', 'favicons', 'body_matches', 'ja4', 'ja4t', 'jarm'].flatMap(k => list(plain(norm[k]).results).map(plain).map(r => olderRow({ ...r, dataset: k })));
        const dns = ['fdns', 'fdns_reverse', 'mx', 'txt', 'rdns'].flatMap(k => olderDns(raw[k])), seen = new Set();
        return { services: scans, dns: dns.filter(r => { const key = [r.type, r.name, r.value].join('|'); return !seen.has(key) && seen.add(key); }), registrations: [...olderRegistration(norm.whois, 'domain'), ...olderRegistration(norm.bgp_whois, 'route'), ...olderRegistration(norm.ip_whois, 'network')],
            ports: [...list(norm.ports), ...list(norm.ip_ports)].map(plain), partial: Object.values(norm).map(plain).filter(p => Number(plain(p.meta).pages) > 1) };
    }

    // ---- Sections ----
    const port = r => { const p = plain(list(r.ports)[0]), number = has(r.port) ? r.port : p.port; return has(number) ? `${number}${r.transport || p.transport ? `/${r.transport || p.transport}` : ''}` : ''; };
    const place = r => text(r.ip) || text(list(r.ips)[0]) || text(r.host) || text(list(r.hosts)[0]), isWeb = r => list(r.titles).length || list(r.urls).length || list(r.headers).length || text(r.server_header) || list(r.content_sha1).length;
    const software = r => uniq([...list(r.products).map(text), ...list(r.cpe).map(text)]), safeUrl = u => M.safeUrl(text(u)) ? O.pivot(text(u), 'url') : esc(text(u));
    const PRINT = { ja4: 'JA4Scan', ja4t: 'JA4TScan', jarm: 'JARM', murmur3: 'Favicon MurmurHash3', content_sha1: 'Content SHA-1' };
    function overview(data, r) {
        const seen = uniq([...r.services.map(s => text(s.date)), ...r.dns.map(d => text(d.date))]).sort().pop(), route = r.registrations.find(x => x.asn) || {}, owner = r.registrations.find(x => x.organization) || {}, issues = list(data.provider_errors);
        return rows([['Indicator', text(data.indicator), true], ['Loaded scan reports', r.services.length.toLocaleString()], ['Loaded DNS records', r.dns.length.toLocaleString()], ['Ports', O.some(uniq([...r.services.map(port), ...r.ports.map(p => text(p.port))]), 12)], ['Protocols', O.some(uniq(r.services.flatMap(s => list(s.protocols).map(text))), 12)],
            ['ASN', route.asn && { html: `${O.pivot(O.asn(text(route.asn)), 'infra')}${route.as_name ? ` ${esc(text(route.as_name))}` : ''}` }], ['Organization', text(owner.organization)], ['Latest observation', time(seen) || 'Not stated'], ['Collected by MANTIS', O.collected(data)]])
            + note('Driftnet scans the internet and collects DNS data. These are its latest saved observations, not the verified current state, and no sign of malicious use.')
            + (r.partial.length ? note(`Driftnet has more reports than it sent. MANTIS loads the first page only: ${r.partial.map(p => `${esc(text(p.dataset))} page 1 of ${esc(text(p.meta.pages))}`).join(', ')}. The numbers count only loaded records.`) : '')
            + (issues.length ? note(`${count(issues.length, 'part')} of this lookup could not be loaded. See Provider Access & Errors.`) : '');
    }
    const registration = items => items.map(r => rows(r.type === 'domain' ? [['Domain', text(r.domain), true], ['Registrar', text(r.registrar)], ['Registered', time(r.created)], ['Updated', time(r.updated)], ['Expires', time(r.expires)], ['Name servers', list(r.nameservers).length ? { html: list(r.nameservers).map(linked).join(', ') } : ''], ['Status', list(r.status).map(text).join(', ')], ['DNSSEC', text(r.dnssec)], ['Organization', text(r.organization)], ['Country', text(r.country)]]
        : [['ASN', text(r.asn) && { html: O.pivot(O.asn(text(r.asn)), 'infra') }], ['Network name', text(r.as_name) || text(r.network_name)], ['Range', text(r.cidr), true], ['Organization', text(r.organization)], ['Country', text(r.country)], ['Registry', text(r.registry)], ['Registered', time(r.created)], ['Updated', time(r.updated)]])).join('');
    const dnsTable = (id, items) => grid(id, items, { heads: ['Type', 'Host name', 'Value', 'Observed'], many: 'records', text: r => [r.type, r.name, r.value].map(text).join(' '), type: r => text(r.type), typeLabel: 'Types', sort: { time: ['Observed, newest first', newest(r => r.date)], type: ['Type', by(r => r.type)], name: ['Host name', by(r => r.name)], value: ['Value', by(r => r.value)] },
        row: r => { const value = text(r.value); return `<tr><td>${cell(text(r.type))}</td><td class="obx-host vtr-mono">${linked(r.name)}</td><td class="shx-wide vtr-mono">${/^(TXT|CAA)$/.test(r.type) ? value.length > 160 ? more(`${value.slice(0, 120)}...`, esc(value)) : esc(value) : linked(value)} ${value ? copyBtn(value, 'value') : ''}${has(r.priority) ? `<small>Priority ${esc(String(r.priority))}</small>` : ''}</td><td class="shx-time">${cell(time(r.date))}</td></tr>`; } });
    function services(id, items) {
        const row = r => {
            const cert = plain(r.certificate), hosts = uniq([...list(r.hosts), ...list(r.ips)].map(text)).filter(h => h !== place(r)), prints = Object.entries(plain(r.fingerprints)).flatMap(([k, v]) => list(v).map(value => [PRINT[k] || k, copied(text(value), 'fingerprint'), true]));
            const body = rows([['Other names and addresses', hosts.length ? { html: hosts.slice(0, 30).map(linked).join(', ') + (hosts.length > 30 ? ` and ${hosts.length - 30} more` : '') } : ''], ['Tags', list(r.tags).map(text).join(', ')], ['Countries', list(r.countries).map(text).join(', ')], ['Entities', list(r.entities).map(text).join(', ')], ['Certificate', text(cert.subject)], ...prints, ...list(r.other).map(plain).slice(0, 20).map(o => [`${text(o.type)}${o.context ? ` (${text(o.context)})` : ''}`, text(o.value), true])])
                + list(r.banners).map(plain).filter(b => b.value).slice(0, 5).map(b => `<h5 class="shx-head">Banner${b.protocol ? ` (${esc(text(b.protocol))})` : ''}</h5><pre class="shx-banner">${esc(text(b.value))}</pre>`).join('');
            return `<tr><td class="obx-host vtr-mono">${linked(place(r)) || muted('Not stated')}</td><td class="shx-port">${esc(port(r)) || muted('Not stated')}</td><td class="shx-wide">${esc(list(r.protocols).map(text).join(', ')) || muted('Not identified')}${body ? more('Details', body) : ''}</td><td class="shx-wide">${esc(O.some(list(r.products).map(text), 4)) || muted('Not stated')}</td><td class="shx-time">${cell(time(r.date))}</td></tr>`;
        };
        return grid(id, items, { heads: ['Host', 'Port', 'Protocol', 'Software', 'Observed'], row, many: 'reports', text: r => [place(r), port(r), ...list(r.hosts), ...list(r.ips), ...list(r.protocols), ...list(r.products), ...list(r.titles), ...list(r.tags)].map(text).join(' '), type: r => text(list(r.protocols)[0]), typeLabel: 'Protocols',
            sort: { time: ['Observed, newest first', newest(r => r.date)], host: ['Host', by(place)], port: ['Port', (a, b) => parseInt(port(a) || 0) - parseInt(port(b) || 0)] } });
    }
    function technology(id, items) {
        const found = new Map();
        for (const r of items) for (const name of software(r)) found.set(name, { name, on: uniq([...(found.get(name)?.on || []), `${place(r)}${port(r) ? `:${port(r).split('/')[0]}` : ''}`]) });
        const kind = s => /^cpe:/i.test(s.name) ? 'CPE' : 'Product';
        return grid(`${id}|software`, [...found.values()], { heads: ['Name', 'Type', 'Observed on'], many: 'entries', text: s => [s.name, ...s.on].join(' '), type: kind, typeLabel: 'Types', sort: { size: ['Most observed first', (a, b) => b.on.length - a.on.length], name: ['Name', by(s => s.name)] }, row: s => `<tr><td class="shx-wide${kind(s) === 'CPE' ? ' vtr-mono' : ''}">${esc(s.name)}</td><td>${kind(s)}</td><td class="shx-wide vtr-mono">${esc(O.some(s.on, 4))}</td></tr>` });
    }
    const web = (id, items) => grid(`${id}|web`, items.filter(isWeb), { heads: ['Host', 'Title', 'Server', 'Address', 'Observed'], many: 'pages', text: r => [place(r), ...list(r.titles), r.server_header, ...list(r.urls)].map(text).join(' '), sort: { time: ['Observed, newest first', newest(r => r.date)], title: ['Title', by(r => list(r.titles)[0])], host: ['Host', by(place)] },
        row: r => { const status = list(r.other).map(plain).find(o => /status/.test(o.type)), headers = list(r.headers).map(plain).filter(h => !/cookie|authorization|token/i.test(text(h.name))), body = rows([['HTTP status', text(status?.value)], ...list(r.content_sha1).map(h => ['Content SHA-1', copied(text(h), 'SHA-1'), true]), ...headers.slice(0, 30).map(h => [text(h.name) || 'Header', text(h.value), true])]);
            return `<tr><td class="obx-host vtr-mono">${linked(place(r))}${port(r) ? `<small>${esc(port(r))}</small>` : ''}</td><td class="shx-wide">${esc(list(r.titles).map(text).join(', ')) || muted('No title')}${body ? more('Details', body) : ''}</td><td>${cell(text(r.server_header))}</td><td class="shx-wide vtr-mono">${list(r.urls).slice(0, 5).map(safeUrl).join('<br>') || muted('Not stated')}</td><td class="shx-time">${cell(time(r.date))}</td></tr>`; } });
    function certificates(id, items) {
        const found = new Map();
        for (const r of items) {
            const c = plain(r.certificate), key = [c.sha256, c.sha1, text(c.subject), text(c.issuer)].join('|');
            if (!text(c.subject) && !text(c.issuer) && !list(c.names).length) continue;
            const known = found.get(key) || { ...c, on: [], date: '', source: [] };
            found.set(key, { ...known, on: uniq([...known.on, place(r)]), source: uniq([...known.source, r.dataset === 'ct' || r.dataset === 'ct_log' ? 'Certificate transparency' : 'Scan']), date: [known.date, text(r.date)].sort().pop() });
        }
        return grid(`${id}|certificates`, [...found.values()], { heads: ['Subject', 'Issuer', 'Observed on', 'Source', 'Observed'], many: 'certificates', text: c => [text(c.subject), text(c.issuer), ...list(c.names).map(text), ...c.on].join(' '), sort: { time: ['Observed, newest first', newest(c => c.date)], subject: ['Subject', by(c => c.subject)] },
            row: c => { const names = list(c.names).map(text), body = rows([['Valid from', time(c.valid_from)], ['Valid to', time(c.valid_to)], ['SHA-256', copied(text(c.sha256), 'SHA-256'), true], ['SHA-1', copied(text(c.sha1), 'SHA-1'), true]]) + (names.length ? `<ul class="lkx-names">${names.slice(0, 200).map(n => `<li>${linked(n)}</li>`).join('')}</ul>` : '');
                return `<tr><td class="shx-wide">${cell(text(c.subject))}${body ? more(names.length ? count(names.length, 'name') : 'Details', body) : ''}</td><td class="shx-wide">${cell(text(c.issuer))}</td><td class="vtr-mono">${esc(O.some(c.on, 4))}</td><td>${esc(c.source.join(', '))}</td><td class="shx-time">${cell(time(c.date))}</td></tr>`; } });
    }
    // ---- Further datasets ----
    const EXTRA = { domain: [['mx', 'MX Records'], ['txt', 'TXT Records'], ['ct', 'Certificate Transparency']], ip: [['rdns', 'Reverse DNS'], ['ip_whois', 'Network Registration']] };
    function further(data) {
        const kind = data.kind || data.query_type, value = text(data.indicator);
        return !EXTRA[kind] || !value ? '' : note('These datasets are not part of the lookup. Each button sends one request to Driftnet.') + `<div class="vld-group">${EXTRA[kind].map(([dataset, label]) => O.loader({ id: `driftnet|${dataset}|${value}`, provider: NAME, url: '/api/driftnet-lazy', keyName: 'driftnet_key', body: { kind: 'dataset', dataset, indicator: value, query_type: kind }, label: `Load ${label}`, cost: '',
            show: a => { const r = read({ normalized: plain(a.normalized) }), id = `driftnet|${dataset}|${value}`, body = (r.dns.length ? dnsTable(`${id}|dns`, r.dns) : '') + registration(r.registrations) + (r.services.length ? certificates(id, r.services) || services(`${id}|services`, r.services) : '');
                return `<h5 class="shx-head">${label}</h5>${body || note('Driftnet has no such records for this indicator.')}${note(`Collected ${esc(O.collected(a))}.${r.partial.length ? ' Driftnet has more records than this first page.' : ''}`)}`; } })).join('')}</div>`;
    }

    function sections(data) {
        const source = plain(data), errors = window.IocSilentPush.errors;
        if (source.error) return O.wrap([['Provider Access & Errors', 'warning', errors([source], NAME)]]);
        const issues = [...list(source.provider_errors), ...Object.entries(Array.isArray(source.provider_errors) ? {} : plain(source.provider_errors)).map(([section, e]) => ({ section: section.replace(/^\//, ''), message: text(plain(e).error) || text(e), detail: text(plain(e).message) }))], r = read(source);
        if (![r.services, r.dns, r.registrations, r.ports, issues].some(x => x.length)) return [];
        const id = `driftnet|${text(source.indicator)}|${text(source.collected_at)}`, scans = r.services.filter(s => !/^ct(_log)?$/.test(s.dataset || ''));
        return O.wrap([['Overview', 'public', overview({ ...source, provider_errors: issues }, r)], ['DNS Records', 'dns', dnsTable(`${id}|dns`, r.dns)], ['Observed Services', 'lan', services(`${id}|services`, scans)], ['Network & Organization', 'hub', registration(r.registrations)], ['Software & Technology', 'code', technology(id, scans)], ['HTTP Metadata', 'language', web(id, scans)],
            ['TLS & Certificates', 'verified_user', certificates(id, r.services)], ['Further Records', 'history', further(source)], ['Provider Access & Errors', 'warning', errors(issues, NAME)]]);
    }
    window.IocDriftnet = { sections };
})();

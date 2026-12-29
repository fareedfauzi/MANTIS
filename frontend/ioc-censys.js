/**
 * Censys results: hosts, search hits, certificates and the history of a host. Shared parts are in ioc-observations.js.
 * Only the buttons for the history and a certificate send a request, one for each click.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, more, list, plain, has, count } = window.IocVirusTotal.ui;
    const { linked, cell, copied, note, muted, time, grid, uniq } = O, text = v => O.flat(v).slice(0, 2000), NAME = 'Censys';
    const by = pick => (a, b) => text(pick(a)).localeCompare(text(pick(b)), undefined, { numeric: true }), newest = pick => (a, b) => text(pick(b)).localeCompare(text(pick(a)));

    // ---- Older lookups ----
    /** Older versions kept the certificate of a service under tls and joined the values of all pages of a service. */
    function olderService(s) {
        if (Array.isArray(s.http) || s.certificate) return s;
        const web = plain(s.http), cert = plain(s.tls), joined = v => list(v).map(text).join(', ');
        const page = { path: joined(web.paths), title: joined(web.titles), status: joined(web.status_codes), server: joined(web.servers), body_hashes: { hash: joined(web.body_hashes) }, favicon_hashes: list(web.favicon_hashes).map(hash => ({ hash })), redirects: list(web.redirects) };
        return { ...s, http: Object.keys(web).length ? [page] : [], tls: {}, certificate: cert.fingerprint_sha256 || cert.subject_dn || list(cert.names).length ? cert : undefined };
    }
    function olderHost(h) {
        const dns = plain(h.dns), back = plain(dns.reverse_dns), forward = plain(dns.forward_dns);
        return { ...h, services: list(h.services).map(s => olderService(plain(s))), dns: 'reverse_dns' in dns || 'forward_dns' in dns ? { names: list(dns.names), reverse: list(back.names), reverse_time: back.resolve_time, forward: Object.fromEntries(Object.entries(forward).map(([name, v]) => [name, plain(v).resolve_time])) } : dns };
    }
    /** Searches of older versions lost the hits of version 3 of the interface. The answer that was saved next to them still has the hosts. */
    function olderHits(raw) {
        const result = plain(plain(raw).result);
        return list(result.hits).map(hit => plain(plain(plain(hit).host_v1).resource)).filter(host => host.ip).map((host, i) => ({ asset_type: 'host', host: { ip: host.ip, location: plain(host.location), autonomous_system: plain(host.autonomous_system),
            services: list(plain(plain(result.hits[i]).host_v1).matched_services).map(plain).map(s => ({ port: s.port, protocol: s.protocol, transport: s.transport_protocol, observed_at: s.scan_time })) } }));
    }
    function read(data) {
        const search = plain(data.search), norm = plain(data.normalized || search.normalized || (data.kind && data.kind !== 'lookup' ? data : {})), kind = norm.kind || data.kind;
        const hits = list(norm.hits).length ? list(norm.hits).map(plain) : olderHits(search.raw || data.raw);
        const of = type => hits.filter(h => h[type]).map(h => plain(h[type]));
        return { kind, norm, hits, hosts: (kind === 'host' ? [norm] : of('host')).map(olderHost), webs: (kind === 'web_property' ? [norm] : of('web_property')).map(olderService), certificates: kind === 'certificate' ? [norm] : of('certificate') };
    }

    // ---- Sections ----
    const place = h => { const l = plain(h.location); return uniq([l.city, l.province, l.country || l.country_code].map(text)).join(', '); };
    const located = h => { const l = plain(h.location); return M.place(uniq([l.city, l.province].map(text)), text(l.country), text(l.country_code)); };
    const network = h => { const a = plain(h.autonomous_system); return { asn: O.asn(text(a.asn)), prefix: text(a.bgp_prefix), org: text(a.organization) || text(a.name) || text(a.description), name: text(a.name) }; };
    const software = s => list(s.software).map(plain).map(w => [text(w.vendor) && !text(w.product).toLowerCase().includes(text(w.vendor).toLowerCase()) ? text(w.vendor) : '', text(w.product), text(w.version)].filter(Boolean).join(' ')).filter(Boolean);
    const subject = c => text(c.subject_cn) || text(c.subject_dn) || text(list(c.names)[0]);
    function overview(data, r, services) {
        const collected = ['Collected by MANTIS', O.collected(data)], seen = uniq(services.map(s => text(s.observed_at))).sort().pop();
        if (r.kind === 'host') {
            const h = r.hosts[0], net = network(h), total = h.service_count;
            return rows([['Indicator', text(h.ip), true], ['ASN', net.asn && { html: O.pivot(net.asn, 'infra') }], ['BGP prefix', net.prefix, true], ['Organization', net.org], ['Location by IP address', place(h)],
                ['Observed services', has(total) ? `${Number(total).toLocaleString()}${total > services.length ? `, ${services.length} loaded` : ''}` : services.length ? `${services.length} loaded` : 'Not stated'], ['Latest observation', time(text(h.last_observed) || seen) || 'Not stated'], collected])
                + note('Censys scans the internet at intervals. This is what it observed last, not the verified current state of the host, and no sign of malicious use.');
        }
        if (r.kind === 'search') {
            const total = Number(r.norm.total), known = has(r.norm.total) && total >= r.hits.length;
            return rows([['Search', text(r.norm.query), true], ['Matches in Censys', known ? total.toLocaleString() : 'Not stated'], ['Loaded', [[r.hosts, 'host'], [r.webs, 'web property', 'web properties'], [r.certificates, 'certificate']].filter(([x]) => x.length).map(([x, ...words]) => count(x.length, ...words)).join(', ') || '0'], ['Latest observation', time(seen) || 'Not stated'], collected])
                + note(`These are indexed observations, not the verified current state, and no sign of malicious use.${known && total > r.hits.length ? ` Everything below counts only the ${r.hits.length} loaded of ${total.toLocaleString()} matches. Use a narrower search to see others.` : ''}`)
                + (r.norm.unread ? note(`${count(r.norm.unread, 'match', 'matches')} could not be read.`) : '');
        }
        return rows([['Indicator', text(r.norm.id) || text(r.norm.hostname) || text(r.norm.fingerprint_sha256), true], collected]);
    }
    function services(id, items, many) {
        const names = s => software(s), vulns = s => list(s.vulnerabilities).map(plain);
        const row = s => {
            const cert = plain(s.certificate), tls = plain(s.tls), web = list(s.http).map(plain), found = vulns(s), product = names(s);
            const body = rows([['Operating system', text(s.operating_systems)], ['Hardware', text(s.hardware)], ['Labels by Censys', text(s.labels)], ['Threat labels by Censys', text(s.threat_labels)], ['TLS version', text(tls.version)], ['Cipher', text(tls.cipher)], ['JARM', copied(text(tls.jarm), 'JARM'), true], ['JA3S', copied(text(tls.ja3s), 'JA3S'), true], ['JA4S', copied(text(tls.ja4s), 'JA4S'), true],
                ['Certificate SHA-256', copied(text(cert.fingerprint_sha256), 'SHA-256'), true], ['Banner SHA-256', copied(text(s.banner_hash), 'banner hash'), true]])
                + (found.length ? `<h5 class="shx-head">Vulnerabilities by software version</h5>${O.folded(['CVE', 'Severity', 'CVSS', 'Known exploited'], found, v => `<tr><td class="vtr-mono">${esc(text(v.id))}</td><td>${cell(text(v.severity))}</td><td>${cell(text(v.cvss))}</td><td>${v.kev === true ? 'Listed' : v.kev === false ? 'Not listed' : muted('Not stated')}</td></tr>`, 'vulnerabilities')}${note('Censys derives these from the version. Nobody has verified that the host is affected.')}` : '')
                + (s.banner ? `<h5 class="shx-head">Banner</h5><pre class="shx-banner">${esc(text(s.banner))}</pre>` : '');
            const page = web.find(p => p.title || p.status) || {};
            return `<tr>${many ? `<td class="obx-host vtr-mono">${linked(s.host)}</td>` : ''}<td class="shx-port">${has(s.port) ? esc(`${s.port}${s.transport ? `/${s.transport}` : ''}`) : muted('Not stated')}</td><td class="shx-wide">${esc(text(s.protocol)) || muted('Not identified')}${product.length ? `<small>${esc(O.some(product, 4))}</small>` : ''}${body ? more('Details', body) : ''}</td>
                <td class="shx-wide">${page.title || page.status ? `${esc(text(page.title)) || muted('No title')}${page.status ? `<small>HTTP ${esc(text(page.status))}</small>` : ''}` : ''}</td><td>${esc(subject(cert))}</td><td class="shx-time">${cell(time(s.observed_at))}</td></tr>`;
        };
        return grid(`${id}|services`, items, { heads: [...(many ? ['Host'] : []), 'Port', 'Service', 'Web page', 'Certificate', 'Observed'], row, many: 'services', text: s => [s.host, s.port, s.protocol, ...names(s), ...list(s.http).map(p => text(plain(p).title)), subject(plain(s.certificate))].join(' '),
            type: s => text(s.protocol), typeLabel: 'Protocols', sort: { port: ['Port', (a, b) => Number(a.port) - Number(b.port) || by(s => s.host)(a, b)], time: ['Observed, newest first', newest(s => s.observed_at)], ...(many ? { host: ['Host', by(s => s.host)] } : {}) } });
    }
    function dnsNames(id, h) {
        const dns = plain(h.dns), forward = plain(dns.forward), back = new Set(list(dns.reverse).map(text)), all = uniq([...list(dns.names).map(text), ...Object.keys(forward), ...back]).map(name => ({ name, seen: forward[name] || (back.has(name) ? dns.reverse_time : ''), kind: [forward[name] ? 'Resolves to this address' : '', back.has(name) ? 'Reverse DNS' : ''].filter(Boolean).join(', ') || 'Associated name' }));
        return grid(`${id}|names`, all, { heads: ['Name', 'Relation', 'Observed'], many: 'names', text: n => `${n.name} ${n.kind}`, type: n => n.kind, typeLabel: 'Relations', sort: { name: ['Name', by(n => n.name)], time: ['Observed, newest first', newest(n => n.seen)] },
            row: n => `<tr><td class="shx-wide vtr-mono">${linked(n.name)} ${window.IocVirusTotal.ui.copyBtn(n.name, 'name')}</td><td>${esc(n.kind)}</td><td class="shx-time">${cell(time(n.seen))}</td></tr>` })
            + (dns.names_total > list(dns.names).length ? note(`Censys sent ${Number(dns.names_total).toLocaleString()} names. MANTIS keeps the first ${list(dns.names).length.toLocaleString()}.`) : '');
    }
    function networks(id, hosts) {
        if (hosts.length === 1) {
            const h = hosts[0], net = network(h), who = plain(h.whois), wn = plain(who.network), wo = plain(who.organization), a = plain(h.autonomous_system);
            return rows([['ASN', net.asn && { html: O.pivot(net.asn, 'infra') }], ['Network name', net.name], ['Organization', net.org], ['Description', text(a.description) !== net.name ? text(a.description) : ''], ['BGP prefix', net.prefix, true], ['Country of the ASN', text(a.country_code)], ['Registered network', [text(wn.name), text(wn.handle)].filter(Boolean).join(', ')],
                ['Registered ranges', text(wn.cidrs), true], ['Allocation', text(wn.allocation_type)], ['Registered', time(wn.created)], ['Registration updated', time(wn.updated)], ['Registered organization', [text(wo.name), text(wo.handle)].filter(Boolean).join(', ')], ['Registered country', text(wo.country)]]);
        }
        const known = hosts.filter(h => network(h).asn || network(h).org || place(h));
        return grid(`${id}|networks`, known, { heads: ['Host', 'Network', 'Organization', 'Location by IP address', 'Matching ports'], many: 'hosts', text: h => [h.ip, ...Object.values(network(h)), place(h)].join(' '), type: h => text(plain(h.location).country) || text(plain(h.location).country_code), typeLabel: 'Countries', sort: { host: ['Host', by(h => h.ip)], org: ['Organization', by(h => network(h).org)] },
            row: h => { const net = network(h); return `<tr><td class="obx-host vtr-mono">${linked(h.ip)}</td><td>${O.pivot(net.asn, 'infra') || muted('Not stated')}${net.prefix ? `<small class="vtr-mono">${esc(net.prefix)}</small>` : ''}</td><td class="shx-wide">${cell(net.org)}</td><td>${located(h) || cell('')}</td><td class="shx-port">${esc(O.some(uniq(list(h.services).map(s => text(s.port)))))}</td></tr>`; } });
    }
    const HASH = { sha256: 'SHA-256', sha1: 'SHA-1', md5: 'MD5', murmur3: 'MurmurHash3', shodan: 'MurmurHash3', hash: 'hash, type not stated', tlsh: 'TLSH' }, hashes = (label, value) => Object.entries(plain(value)).map(([kind, v]) => [`${label} ${HASH[kind] || kind}`, copied(text(v), 'hash'), true]);
    function web(id, items) {
        const pages = items.flatMap(s => list(s.http).map(p => ({ ...plain(p), host: s.host, port: s.port, observed_at: plain(p).observed_at || s.observed_at }))).filter(p => p.title || p.status || p.server || Object.keys(plain(p.body_hashes)).length);
        return grid(`${id}|web`, pages, { heads: ['Address', 'Title', 'Server', 'Status', 'Observed'], many: 'pages', text: p => [p.host, p.port, p.path, p.title, p.server, p.status].map(text).join(' '), type: p => text(p.status), typeLabel: 'Statuses', sort: { host: ['Address', by(p => `${p.host}:${p.port}`)], time: ['Observed, newest first', newest(p => p.observed_at)], title: ['Title', by(p => p.title)] },
            row: p => `<tr><td class="obx-host vtr-mono">${esc(text(p.host))}${has(p.port) ? `:${esc(p.port)}` : ''}${p.path && p.path !== '/' ? `<small>${esc(text(p.path))}</small>` : ''}</td><td class="shx-wide">${esc(text(p.title)) || muted('No title')}${(b => b ? more('Details', b) : '')(rows([...hashes('Page', p.body_hashes), ...list(p.favicon_hashes).flatMap(f => hashes('Icon', f)), ['Banner SHA-256', copied(text(p.banner_hash), 'banner hash'), true], ['Redirects', list(p.redirects).map(text).join(' then '), true]]))}</td>
                <td>${cell(text(p.server))}</td><td>${cell(text(p.status))}</td><td class="shx-time">${cell(time(p.observed_at))}</td></tr>` });
    }
    const certFacts = c => rows([['Subject', text(c.subject_dn), true], ['Issuer', text(c.issuer_dn), true], ['Valid', c.valid_from || c.valid_to ? `${time(c.valid_from) || 'Not stated'} to ${time(c.valid_to) || 'not stated'}` : ''], ['Serial number', copied(text(c.serial), 'serial number'), true], ['Signature', text(c.signature_algorithm)], ['Validation', text(c.validation_level)], ['Revoked', c.revoked === true ? 'Yes' : c.revoked === false ? 'No' : ''], ['Added to Censys', time(c.added_at)], ['SHA-256', copied(text(c.fingerprint_sha256), 'SHA-256'), true], ['SHA-1', copied(text(c.fingerprint_sha1), 'SHA-1'), true]])
        + (list(c.names).length ? more(`${count(c.names_total || c.names.length, 'name')} in the certificate`, `<ul class="lkx-names">${c.names.slice(0, 200).map(n => `<li>${linked(n)}</li>`).join('')}</ul>${(c.names_total || c.names.length) > 200 ? note('The first 200 names are shown.') : ''}`) : '');
    function certificates(id, items, alone) {
        const found = new Map();
        for (const { cert, where } of [...items.map(s => ({ cert: plain(s.certificate), where: s.host ? `${text(s.host)}${has(s.port) ? `:${s.port}` : ''}` : '' })), ...alone.map(cert => ({ cert, where: '' }))]) {
            const key = text(cert.fingerprint_sha256) || [subject(cert), cert.serial].join('|');
            if (key === '|') continue;
            const known = found.get(key) || { ...cert, on: [] };
            found.set(key, { ...cert, ...known, on: uniq([...known.on, where]) });
        }
        const state = c => { const end = Date.parse(text(c.valid_to)); return end ? M.badge(end < Date.now() ? 'high' : 'neutral', end < Date.now() ? 'Expired' : 'Within its dates', 'By the dates in the certificate. This does not check the chain or a revocation.') : muted('Not stated'); };
        return grid(`${id}|certificates`, [...found.values()], { heads: ['Subject', 'Issuer', 'Valid until', 'Validity', 'Observed on'], many: 'certificates', text: c => [subject(c), c.issuer_dn, c.issuer_cn, c.fingerprint_sha256, ...list(c.names), ...c.on].map(text).join(' '), sort: { subject: ['Subject', by(subject)], end: ['Valid until', by(c => c.valid_to)] },
            row: c => `<tr><td class="shx-wide">${cell(subject(c))}${more('Details', certFacts(c) + (/^[a-f\d]{64}$/i.test(text(c.fingerprint_sha256)) && alone.length + items.length && !c.serial ? O.loader({ id: `censys|certificate|${c.fingerprint_sha256}`, provider: NAME, url: '/api/censys-lazy', keyName: 'censys_key', body: { kind: 'certificate', fingerprint: c.fingerprint_sha256 }, label: 'View Certificate', cost: '1 request, 1 Censys credit', symbol: 'verified_user', show: a => certFacts(plain(a.normalized)) + note(`Collected ${esc(O.collected(a))}.`) }) : ''))}</td>
                <td>${cell(text(c.issuer_cn) || text(c.issuer_dn))}</td><td class="shx-time">${cell(time(c.valid_to))}</td><td>${state(c)}</td><td class="vtr-mono">${esc(O.some(c.on, 4))}</td></tr>` });
    }
    function timeline(id, answer) {
        const norm = plain(answer.normalized), events = list(norm.events).map(plain);
        const limits = [norm.partial ? `Censys stopped at ${time(norm.scanned_to) || 'an earlier time'}, so older events are missing.` : '', norm.unread ? `${count(norm.unread, 'event')} could not be read.` : ''].filter(Boolean).join(' ');
        return (events.length ? grid(id, events, { heads: ['Time', 'Event', 'Port', 'Details'], many: 'events', text: e => [e.timestamp, e.kind, e.port, e.protocol, e.detail, ...list(e.names)].map(text).join(' '), type: e => text(e.kind), typeLabel: 'Events', sort: { new: ['Newest first', newest(e => e.timestamp)], old: ['Oldest first', by(e => e.timestamp)] },
            row: e => `<tr><td class="shx-time">${esc(time(e.timestamp))}</td><td>${cell(text(e.kind))}</td><td class="shx-port">${has(e.port) ? esc(`${e.port}${e.transport ? `/${e.transport}` : ''}`) : ''}</td><td class="shx-wide">${[esc(text(e.protocol)), esc(text(e.detail)), ...list(e.names).slice(0, 20).map(linked)].filter(Boolean).join(', ')}</td></tr>` }) : note(`Censys returned no events of the last ${esc(text(norm.days) || 'requested')} days. The host can have been observed without a change.`))
            + note(`${esc(limits)} Collected ${esc(O.collected(answer))}.`.trim());
    }
    const history = ip => `${note('The history is not part of the lookup. How far it goes back depends on the plan: seven days need the Starter plan, and more needs a plan above it.')}${[7, 31].map(days => {
        const id = `censys|history|${ip}|${days}`;
        return O.loader({ id, provider: NAME, url: '/api/censys-lazy', keyName: 'censys_key', body: { kind: 'history', ip, days }, label: `View History of ${days} Days`, cost: '1 request. Censys does not state the credits.', symbol: 'history', show: a => `<h5 class="shx-head">Last ${days} days</h5>${timeline(id, a)}` });
    }).join('')}`;

    function sections(data) {
        const source = plain(data);
        if (source.error) return O.wrap([['Provider Access & Errors', 'warning', window.IocSilentPush.errors([source], NAME)]]);
        const r = read(source), id = `censys|${text(r.norm.ip) || text(r.norm.query) || text(r.norm.id) || text(r.norm.fingerprint_sha256)}|${text(source.collected_at)}`;
        if (r.kind === 'host_timeline') return O.wrap([['Host History', 'history', timeline(id, source)]]);
        const known = r.hosts.some(h => list(h.services).length || network(h).asn || network(h).org || place(h) || list(plain(h.dns).names).length);
        if (!known && !r.webs.length && !r.certificates.length) return [];
        const items = [...r.hosts.flatMap(h => list(h.services).map(s => ({ ...plain(s), host: h.ip }))), ...r.webs.map(w => ({ ...w, host: w.hostname || w.id, protocol: w.protocol || 'HTTP' }))], one = r.kind === 'host' && r.hosts[0];
        return O.wrap([['Overview', 'public', overview(source, r, items)], ['Observed Services', 'lan', services(id, items, !one)], ['DNS Names', 'dns', one ? dnsNames(id, one) : ''], ['Network & Organization', 'hub', networks(id, r.hosts)], ['HTTP Metadata', 'language', web(id, items)],
            ['TLS & Certificates', 'verified_user', certificates(id, items, r.certificates)], ['Host History', 'history', one && one.ip ? history(text(one.ip)) : '']]);
    }
    window.IocCensys = { sections };
})();

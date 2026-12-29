/**
 * LeakIX results of an address or domain: observed services and reported exposures. The tables are in ioc-observations.js.
 * Only the named fields are read, also from older lookups, so contents of an exposure cannot reach the page.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, more, list, plain, count } = window.IocVirusTotal.ui;
    const SECRET = /-----BEGIN[\s\S]*|\b(?:pass(?:word|wd)?|pwd|secret|token|api[-_ ]?key|authorization)\s*[:=]\s*\S+|\b\w+:\/\/[^\s/@]+@\S+|[\w.+-]+@[\w-]+\.[\w.-]+|\b[A-Za-z0-9+/_-]{64,}/gi;
    const safe = (value, limit = 160) => O.flat(value).replace(SECRET, '[removed]').slice(0, limit);
    const isIp = v => /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || (/^[\da-f:.]+$/i.test(v) && v.split(':').length > 2);

    /** A saved service or an event of a LeakIX answer. Older versions stored the transport as the text "['tcp', 'tls']". */
    function base(r) {
        const pick = (...paths) => safe(O.pick(r, ...paths)), host = pick('host', 'domain'), ip = pick('ip') || (isIp(host) ? host : '');
        const transport = Array.isArray(r.transport) ? r.transport.map(String) : (O.flat(r.transport).match(/\w+/g) || []);
        return { ip, name: isIp(host) ? '' : host, port: pick('port'), transport: transport[0] || '', service: pick('protocol'), product: pick('service.software.name') || (typeof r.service === 'string' ? safe(r.service) : '') || pick('product'),
            version: pick('version', 'service.software.version'), seen: pick('observed_at', 'time'), plugin: pick('plugin', 'event_source') };
    }
    function item(r) {
        const pick = (...paths) => safe(O.pick(r, ...paths)), exact = (...paths) => O.pick(r, ...paths).slice(0, 80), cert = plain(r.certificate), names = O.dig(r, 'certificate.names') || O.dig(r, 'ssl.certificate.domain'), o = base(r);
        return { ...o, title: pick('title', 'http.title'), server: pick('server', 'http.header.server'), status: pick('status', 'http.status').replace(/^0$/, ''), os: pick('os', 'service.software.os'),
            asn: O.asn(pick('asn', 'network.asn')), org: pick('organization', 'network.organization_name'), network: typeof r.network === 'string' ? safe(r.network) : pick('network.network'),
            country: pick('country', 'geoip.country_name', 'geoip.country_iso_code'), region: pick('region', 'geoip.region_name'), city: pick('city', 'geoip.city_name'),
            tls: [pick('tls_version', 'ssl.version'), pick('cipher', 'ssl.cypher_suite')].filter(Boolean).join(', '), jarm: exact('jarm', 'ssl.jarm'),
            cert: { subject: safe(cert.subject) || pick('ssl.certificate.cn'), issuer: safe(cert.issuer) || pick('ssl.certificate.issuer_name'), sha256: exact('certificate.sha256', 'ssl.certificate.fingerprint'),
                from: pick('certificate.valid_from', 'ssl.certificate.not_before'), to: pick('certificate.valid_to', 'ssl.certificate.not_after'), names: list(names).map(n => safe(n)) },
            http: [['Modules', list(r.modules).map(m => [safe(m?.name), safe(m?.version)].filter(Boolean).join(' ')).filter(Boolean).join(', ')], ['Public key', safe(cert.key)], ['LeakIX plugin', o.plugin]] };
    }
    const exposure = r => ({ ...base(r), category: safe(O.pick(r, 'category', 'leak.type'), 60), stage: safe(O.pick(r, 'stage', 'leak.stage'), 40), severity: safe(O.pick(r, 'severity', 'leak.severity'), 20).toLowerCase() });

    const LEVEL = { critical: 'critical', high: 'high', medium: 'medium', low: 'low' };
    const severity = v => v ? M.badge(LEVEL[v] || 'neutral', v.charAt(0).toUpperCase() + v.slice(1), 'As stated by LeakIX, not checked by MANTIS') : O.muted('Not stated');
    const label = f => f.category || f.plugin.replace(/Plugin$/, '') || 'Not stated';
    /** Repeated reports of the same finding on the same service are one row with the first and last time. */
    function grouped(found) {
        const groups = new Map();
        found.forEach(f => { const key = [f.ip, f.name, f.port, f.plugin, f.category, f.severity].join('|'); groups.set(key, [...(groups.get(key) || []), f]); });
        const rank = f => ['critical', 'high', 'medium', 'low'].indexOf(f.severity) + 1 || 9;
        return [...groups.values()].map(g => g.sort((a, b) => b.seen.localeCompare(a.seen))).sort((a, b) => rank(a[0]) - rank(b[0]) || b[0].seen.localeCompare(a[0].seen));
    }
    function findings(found) {
        return `${O.note('LeakIX reported these exposures at the stated time. They are historical observations, not vulnerabilities that MANTIS or LeakIX has confirmed today. MANTIS does not keep or show exposed content, credentials or file names.')}
            ${O.folded(['Reported exposure', 'Severity by LeakIX', 'Host', 'Last observed'], grouped(found), g => {
                const f = g[0], facts = rows([['LeakIX plugin', f.plugin], ['Stage', f.stage], ['Software', [f.product, f.version].filter(Boolean).join(' ')], ['Reports', g.length > 1 ? `${g.length}, first ${O.time(g[g.length - 1].seen) || 'not stated'}` : '']]);
                return `<tr><td class="shx-wide">${esc(label(f))}${facts ? more('Details', facts) : ''}</td><td>${severity(f.severity)}</td>
                    <td class="obx-host vtr-mono">${O.pivot(f.ip, 'ip')}${f.name ? `<small>${O.pivot(f.name, 'domain')}</small>` : ''}${f.port ? `<small>Port ${esc(f.port)}</small>` : ''}</td><td class="shx-time">${esc(O.time(f.seen)) || O.muted('Not stated')}</td></tr>`;
            }, 'findings')}`;
    }
    function overview(data, items, found, indicator) {
        const legacy = !('leaks' in data) && !('Leaks' in data), all = [...items, ...found], seen = O.uniq(all.map(o => o.seen)).sort();
        const amount = (n, received) => received > n ? `${n} loaded of ${received} received` : String(n);
        const place = O.uniq(items.map(o => M.place([o.city], o.country)));
        const unread = (Number(data.services_unread) || 0) + (Number(data.leaks_unread) || 0);
        return `${rows([['Indicator', indicator, true], ['Observed services', amount(items.length, data.services_received)], ['Reported exposures', legacy ? 'Not saved by this older lookup' : amount(found.length, data.leaks_received)],
            ['Organization', O.some(O.uniq(items.map(o => o.org)), 3) || 'Not stated'], ['Network', O.some(O.uniq(items.map(o => o.asn)), 5) || 'Not stated'], ['Location by IP address', place.length ? { html: O.some(place, 3) } : 'Not stated'],
            ['Latest observation', seen.length ? O.time(seen[seen.length - 1]) : 'Not stated'], ['Collected by MANTIS', O.collected(data)]])}
            ${O.note('LeakIX indexes services and exposures at intervals. Free accounts see results with a delay, and some checks only appear in paid plans, so a missing exposure does not show that there is none.')}
            ${unread ? O.note(`${count(unread, 'record')} could not be read and ${unread === 1 ? 'is' : 'are'} not shown.`) : ''}`;
    }
    function subdomains(names) {
        const link = n => `<li>${O.pivot(n, 'domain')}</li>`, block = items => `<ul class="lkx-names">${items.map(link).join('')}</ul>`;
        return `${block(names.slice(0, 20))}${names.length > 20 ? more(`Show the other ${names.length - 20} subdomains`, block(names.slice(20))) : ''}${O.note('Saved by an earlier lookup. New lookups do not collect subdomains.')}`;
    }
    function sections(data, context = {}) {
        const source = plain(data), found = [source.leaks, source.Leaks].map(list).find(l => l.length) || [], services = [source.services, source.Services].map(list).find(l => l.length) || [];
        const known = o => o.ip || o.name, leaks = found.map(r => exposure(plain(r))).filter(known), items = services.map(r => item(plain(r))).filter(known);
        const names = O.uniq(list(source.subdomains).map(s => safe(typeof s === 'string' ? s : s?.subdomain)).filter(n => /^[\w*.-]+$/.test(n)));
        if (!items.length && !leaks.length && !names.length) return [];
        const top = overview(source, items, leaks, source.ip || source.domain || context.indicator);
        return O.sections('LeakIX', source, { items, layout: parts => [['Overview', 'public', top], ['Reported Exposure Findings', 'warning', leaks.length ? findings(leaks) : ''], ['Observed Services', 'lan', parts.services()],
            ['Network & Organization', 'hub', parts.network()], ['TLS & Certificates', 'verified_user', parts.tls()], ['Subdomains', 'dns', names.length ? subdomains(names) : '']] });
    }
    window.IocLeakix = { sections };
})();

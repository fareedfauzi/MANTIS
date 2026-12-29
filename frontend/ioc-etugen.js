/**
 * Etugen results: threat hosts, their services, and exposed files as numbers only. Shared parts are in ioc-observations.js.
 * Nothing here sends a request. Names, paths, contents and links of exposed files are never shown, also not from older lookups.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, more, list, plain, has, count } = window.IocVirusTotal.ui;
    const { linked, cell, copied, note, muted, time, grid, uniq, dig } = O, text = v => O.flat(v).slice(0, 1000), NAME = 'Etugen';
    const by = pick => (a, b) => text(pick(a)).localeCompare(text(pick(b)), undefined, { numeric: true }), newest = pick => (a, b) => text(pick(b)).localeCompare(text(pick(a)));
    const isIp = v => /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || (/^[\da-f:.]+$/i.test(v) && v.split(':').length > 2), isName = v => /^(\*\.)?([\w-]+\.)+[a-z][\w-]+\.?$/i.test(v);

    // ---- Older lookups ----
    /** Older versions saved the answers of Etugen as they came. The same rules as in the backend apply: listed fields only, and exposed files only as numbers. */
    const FILE = ['path', 'filename', 'file_name', 'filepath', 'file_path', 'sha256', 'sha1', 'md5', 'size', 'content_type', 'mime', 'extension', 'download_url'];
    const HOST = ['score', 'risk_score', 'threat_score', 'asn', 'org', 'organization', 'as_org', 'country', 'country_code', 'city', 'classification', 'category', 'malware', 'malware_family', 'tags', 'labels', 'techniques', 'mitre', 'services', 'ports', 'open_ports', 'rdns', 'reverse_dns', 'first_seen', 'last_seen', 'whois'];
    const words = v => uniq((Array.isArray(v) ? v : typeof v === 'string' ? v.split(',') : v ? [v] : []).map(x => text(x?.label || x?.family || x)).filter(x => /^[^\W_][\w :+.()-]{0,59}$/.test(x) && !/passw/i.test(x)));
    const pick = (o, ...names) => names.map(n => text(dig(o, n))).find(Boolean) || '', names = (o, ...keys) => uniq(keys.flatMap(k => [dig(o, k)].flat()).map(text).filter(isName));
    function older(data) {
        const hosts = [], services = [], registrations = [], categories = new Map(), exposed = [];
        const service = (s, host) => services.push({ host, port: pick(s, 'port'), transport: pick(s, 'transport'), protocol: pick(s, 'protocol', 'service'), product: pick(s, 'product'), version: pick(s, 'version'), title: pick(s, 'title', 'http.title'), server: pick(s, 'server', 'http.server'), status: pick(s, 'status_code', 'http.status'), observed_at: pick(s, 'last_seen', 'lastSeen', 'updated') });
        const read = (value, file, depth = 0) => {
            if (Array.isArray(value)) return value.forEach(v => read(v, file, depth + 1));
            const o = plain(value), filled = k => has(o[k]) && !(typeof o[k] === 'object' && !Object.keys(o[k]).length);
            if (depth > 4 || o.error) return;
            for (const [k, isFile] of [['results', file], ['data', file], ['items', file], ['hits', file], ['threats', false], ['hosts', false], ['files', true], ['trashpile', true]]) if (o[k] && typeof o[k] === 'object') read(o[k], isFile, depth + 1);
            if (FILE.some(filled)) { exposed.push(o); return words(o.category || o.tags || o.labels).concat(words(o.category || o.tags || o.labels).length ? [] : ['Not classified']).forEach(c => categories.set(c, (categories.get(c) || 0) + 1)); }
            if (!HOST.some(filled)) return;
            const ip = isIp(pick(o, 'ip', 'host')) ? pick(o, 'ip', 'host') : '', found = names(o, 'domain', 'hostname', 'host');
            hosts.push({ ip, names: found, asn: O.asn(pick(o, 'asn', 'as_number')), organization: pick(o, 'org', 'organization', 'as_org'), country: pick(o, 'country', 'country_code'), city: pick(o, 'city'), reverse_dns: names(o, 'rdns', 'reverse_dns'), score: pick(o, 'risk_score', 'threat_score', 'score'), classifications: words(o.classification || o.category), malware: words(o.malware || o.malware_family), tags: words(o.tags || o.labels),
                techniques: uniq([o.techniques || o.mitre || []].flat().map(t => (/\bT\d{4}(\.\d{3})?\b/.exec(text(t?.id || t)) || [])[0])).map(id => ({ id })), first_seen: pick(o, 'first_seen', 'firstSeen', 'created'), last_seen: pick(o, 'last_seen', 'lastSeen', 'updated') });
            list(o.services).map(plain).forEach(s => service(s, ip || found[0] || ''));
        };
        for (const key of ['search', 'threat', 'threats']) read(data[key], false);
        Object.values(plain(data.host_details)).forEach(v => read(v, false));
        for (const key of ['trashpile_host', 'trashpile']) read(data[key], true);
        for (const [id, v] of Object.entries(plain(data.host_services))) list(Array.isArray(v) ? v : plain(v).services || plain(v).results || plain(v).data).map(plain).filter(s => s.port).forEach(s => service(s, text(s.ip) || (isIp(id) ? id : '')));
        for (const w of [data.whois].flat().map(plain)) { const r = { domain: pick(w, 'domain', 'domain_name'), registrar: pick(w, 'registrar'), created: pick(w, 'created', 'created_date'), expires: pick(w, 'expires', 'expiry_date'), nameservers: names(w, 'nameservers', 'name_servers') }; if (r.registrar || r.created || r.expires || r.nameservers.length) registrations.push(r); }
        const merged = new Map(), seen = new Set();
        for (const h of hosts) { const key = h.ip || h.names[0], known = merged.get(key); merged.set(key, known ? Object.fromEntries(Object.keys(h).map(k => [k, Array.isArray(h[k]) ? [...new Map([...known[k], ...h[k]].map(x => [x.id || x, x])).values()] : known[k] || h[k]])) : h); }
        return { hosts: [...merged.values()], services: services.filter(s => { const key = JSON.stringify([s.host, s.port, s.protocol, s.product]); return !seen.has(key) && seen.add(key); }), registrations, exposure: exposed.length ? { total: exposed.length, loaded: exposed.length, categories: [...categories].map(([name, n]) => ({ name, count: n })).sort((a, b) => b.count - a.count) } : {} };
    }

    // ---- Sections ----
    const label = h => text(h.ip) || text(list(h.names)[0]), score = h => has(h.score) ? `${text(h.score)} of 100` : '', service = s => [text(s.product), text(s.version)].filter(Boolean).join(' '), at = s => `${text(s.host)}${has(s.port) ? `:${s.port}` : ''}`;
    const techniques = h => list(h.techniques).map(plain).map(t => `${text(t.id)}${t.name ? ` ${text(t.name)}` : ''}`);
    const chips = (title, values) => values.length ? `<h4>${title}</h4><div class="vtr-tags">${values.map(v => `<span class="vtr-tag">${v}</span>`).join('')}</div>` : '';
    const search = (name, type) => `<a href="#" class="pivot-keyword-link" data-kw="${esc(text(name))}" data-kwtype="${type}">${esc(text(name))}</a>`;
    /** What Etugen states about a host, the most telling first. */
    function assessment(h) {
        const names = k => list(h[k]).map(text).filter(Boolean), top = [...names('classifications').map(c => M.badge('high', c, 'Classification by Etugen')), ...(h.open_directory ? [M.badge('medium', 'Open directory', 'Etugen reports an open directory on this host. That alone does not show malicious use.')] : [])];
        return `${top.length ? `<div class="vtr-tags">${top.join('')}</div>` : ''}${rows([['Risk score', score(h)], ['Severity', text(h.severity)], ['Confidence', text(h.confidence)], ['Malware', names('malware').length ? { html: names('malware').map(m => search(m, 'malware_family')).join(', ') } : ''],
            ['Threat actor', names('actors').length ? { html: names('actors').map(a => search(a, 'threat_actor')).join(', ') } : ''], ['Campaign', names('campaigns').join(', ')]])}
            ${chips('MITRE ATT&amp;CK', techniques(h).map(esc))}${chips('Vulnerabilities', names('cves').map(esc))}${chips('Tags', names('tags').map(esc))}
            ${list(h.references).length ? `<h4>References</h4><ul class="vtr-names">${h.references.map(u => M.safeUrl(u)).filter(Boolean).map(u => `<li>${window.IocVirusTotal.ui.external(u, u.replace(/^https:\/\//, ''))}</li>`).join('')}</ul>` : ''}`;
    }
    function overview(data, n) {
        const one = n.hosts.length === 1 ? n.hosts[0] : {}, all = pickList => uniq(n.hosts.flatMap(h => list(h[pickList]).map(text))), seen = [...n.hosts, plain(n.exposure)], first = uniq(seen.map(h => text(h.first_seen))).sort()[0], last = uniq([...seen.map(h => text(h.last_seen)), ...n.services.map(s => text(s.observed_at))]).sort().pop(), files = plain(n.exposure).total, issues = list(data.provider_errors), size = n_ => n_ ? n_.toLocaleString() : '';
        return assessment(n.hosts.length === 1 ? one : { classifications: all('classifications'), malware: all('malware'), actors: all('actors'), campaigns: all('campaigns') })
            + rows([['Indicator', text(data.indicator) || label(one), true], ['Threat hosts', n.hosts.length > 1 ? size(n.hosts.length) : ''], ['Observed services', size(n.services.length)], ['Reported exposed files', size(files)], ['First seen', time(first)], ['Last seen', time(last)], ['Collected by MANTIS', O.collected(data)]])
            + note('These are statements and earlier observations of Etugen. MANTIS did not verify them, and they do not show the current state.')
            + (!n.hosts.length && files ? note('Etugen has no threat record for this indicator, only exposed files. An exposed file alone does not show malicious use.') : '')
            + (issues.length ? note(`${count(issues.length, 'part')} of this lookup could not be loaded. See Provider Access & Errors.`) : '')
            + (n.hosts.some(h => has(h.score)) ? note('The risk score runs from 0 to 100. Etugen does not explain what the values mean, so MANTIS does not rate them.') : '')
            + (list(n.unread).length ? note(`Etugen also sent ${count(n.unread.length, 'field')} that it does not document. MANTIS does not show ${n.unread.length === 1 ? 'it' : 'them'}.`) : '');
    }
    function threats(id, hosts) {
        const known = hosts.filter(h => has(h.score) || ['classifications', 'malware', 'tags', 'techniques', 'actors', 'campaigns', 'cves'].some(k => list(h[k]).length));
        const facts = h => assessment(h) + rows([['First seen', time(h.first_seen)], ['Last seen', time(h.last_seen)]]);
        if (hosts.length < 2) return ''; // the assessment above already describes the only host
        return grid(`${id}|threats`, known, { heads: ['Host', 'Classification', 'Malware', 'Risk score', 'Last seen'], many: 'hosts', text: h => [label(h), ...list(h.classifications), ...list(h.malware), ...list(h.tags), ...techniques(h)].map(text).join(' '), type: h => text(list(h.classifications)[0]), typeLabel: 'Classifications', sort: { score: ['Risk score, highest first', (a, b) => Number(b.score || -1) - Number(a.score || -1)], time: ['Last seen, newest first', newest(h => h.last_seen)], host: ['Host', by(label)] },
            row: h => `<tr><td class="obx-host vtr-mono">${linked(label(h))}</td><td>${cell(list(h.classifications).map(text).join(', '))}</td><td class="shx-wide">${cell(list(h.malware).map(text).join(', '))}${['tags', 'techniques', 'actors', 'campaigns', 'cves', 'references'].some(k => list(h[k]).length) ? more('Details', facts(h)) : ''}</td><td>${cell(score(h))}</td><td class="shx-time">${cell(time(h.last_seen))}</td></tr>` });
    }
    function network(id, hosts) {
        const place = h => [h.city, h.country || h.country_code].map(text).filter(Boolean).join(', '), located = h => M.place([text(h.city)], text(h.country), text(h.country_code)), known = hosts.filter(h => h.asn || h.organization || h.network || place(h) || list(h.reverse_dns).length || list(h.names).length && h.ip), asn = h => O.pivot(O.asn(text(h.asn)), 'infra'), rdns = h => list(h.reverse_dns).map(linked).join(', ');
        if (known.length === 1) { const h = known[0]; return rows([['IP address', h.ip ? { html: linked(h.ip) } : ''], ['Host names', list(h.names).length ? { html: O.uniq(h.names).slice(0, 20).map(linked).join(', ') } : ''], ['Reverse DNS', rdns(h) ? { html: rdns(h) } : ''], ['ASN', h.asn ? { html: asn(h) } : ''], ['Organization', text(h.organization)], ['Network', text(h.network), true], ['Location by IP address', located(h) && { html: located(h) }]]); }
        return grid(`${id}|network`, known, { heads: ['Host', 'Network', 'Organization', 'Location by IP address', 'Reverse DNS'], many: 'hosts', text: h => [label(h), h.asn, h.organization, h.network, place(h), ...list(h.reverse_dns)].map(text).join(' '), type: h => text(h.country) || text(h.country_code), typeLabel: 'Countries', sort: { host: ['Host', by(label)], org: ['Organization', by(h => h.organization)] },
            row: h => `<tr><td class="obx-host vtr-mono">${linked(label(h))}</td><td>${asn(h) || muted('Not stated')}${h.network ? `<small class="vtr-mono">${esc(text(h.network))}</small>` : ''}</td><td class="shx-wide">${cell(text(h.organization))}</td><td>${located(h) || cell('')}</td><td class="shx-wide vtr-mono">${rdns(h) || muted('Not stated')}</td></tr>` });
    }
    function dns(id, n) {
        const records = grid(`${id}|dns`, list(n.dns).map(plain), { heads: ['Type', 'Name', 'Value', 'Observed'], many: 'records', text: r => [r.type, r.name, r.value].map(text).join(' '), type: r => text(r.type), typeLabel: 'Types', sort: { type: ['Type', by(r => r.type)], value: ['Value', by(r => r.value)] }, row: r => `<tr><td>${esc(text(r.type))}</td><td class="obx-host vtr-mono">${linked(r.name)}</td><td class="shx-wide vtr-mono">${/^(TXT|CAA)$/.test(r.type) ? esc(text(r.value)) : linked(r.value)}</td><td class="shx-time">${cell(time(r.observed_at))}</td></tr>` });
        const whois = grid(`${id}|whois`, n.registrations, { heads: ['Registration', 'Registered', 'Updated', 'Expires', 'Name servers'], many: 'registrations', text: r => Object.values(r).map(text).join(' '), sort: { time: ['Newest first', newest(r => r.observed_at || r.updated || r.created)] }, row: r => `<tr><td class="shx-wide">${cell(text(r.registrar) || text(r.organization) || text(r.network_name))}${r.domain || r.network ? `<small class="vtr-mono">${esc(text(r.domain) || text(r.network))}</small>` : ''}${r.observed_at ? `<small>Observed ${esc(time(r.observed_at))}</small>` : ''}</td>
            <td class="shx-time">${cell(time(r.created))}</td><td class="shx-time">${cell(time(r.updated))}</td><td class="shx-time">${cell(time(r.expires))}</td><td class="shx-wide vtr-mono">${list(r.nameservers).map(linked).join('<br>') || muted('Not stated')}</td></tr>` });
        return records + (whois ? `${records ? '<h5 class="shx-head">Registration</h5>' : ''}${whois}` : '');
    }
    const services = (id, items) => grid(`${id}|services`, items, { heads: ['Host', 'Port', 'Protocol', 'Product', 'Observed'], many: 'services', text: s => [s.host, s.port, s.protocol, s.product, s.version, s.title].map(text).join(' '), type: s => text(s.protocol), typeLabel: 'Protocols', sort: { port: ['Port', (a, b) => Number(a.port) - Number(b.port)], host: ['Host', by(s => s.host)], time: ['Observed, newest first', newest(s => s.observed_at)] },
        row: s => { const body = rows([['First seen', time(s.first_seen)], ['HTTP server', text(s.server)], ['HTTP status', text(s.status)], ['JARM', copied(text(s.jarm), 'JARM'), true]]); return `<tr><td class="obx-host vtr-mono">${linked(s.host)}</td><td class="shx-port">${has(s.port) ? esc(`${s.port}${s.transport ? `/${s.transport}` : ''}`) : muted('Not stated')}</td><td>${cell(text(s.protocol))}</td><td class="shx-wide">${cell(service(s))}${s.title ? `<small>Page title: ${esc(text(s.title))}</small>` : ''}${body ? more('Details', body) : ''}</td><td class="shx-time">${cell(time(s.observed_at))}</td></tr>`; } });
    function software(id, n) {
        const found = new Map(), add = (name, version, where) => { if (!name) return; const key = `${name}|${version}`.toLowerCase(), known = found.get(key) || { name, version, on: [] }; known.on = uniq([...known.on, where]); found.set(key, known); };
        for (const s of n.services) { add(text(s.product), text(s.version), at(s)); list(s.technologies).forEach(t => add(text(t), '', at(s))); }
        list(n.technologies).forEach(t => add(text(t), '', ''));
        return grid(`${id}|software`, [...found.values()], { heads: ['Name', 'Version', 'Observed on'], many: 'entries', text: s => [s.name, s.version, ...s.on].join(' '), sort: { name: ['Name', by(s => s.name)], size: ['Most observed first', (a, b) => b.on.length - a.on.length] }, row: s => `<tr><td class="shx-wide">${esc(s.name)}</td><td>${cell(s.version)}</td><td class="shx-wide vtr-mono">${cell(O.some(s.on, 4))}</td></tr>` });
    }
    function certificates(id, items) {
        const found = new Map();
        for (const s of items) { const c = plain(s.certificate), key = text(c.sha256) || `${text(c.subject)}|${text(c.issuer)}|${text(c.valid_to)}`; if (!key.replace(/\|/g, '')) continue; const known = found.get(key) || { ...c, on: [] }; known.on = uniq([...known.on, at(s)]); found.set(key, known); }
        return grid(`${id}|certificates`, [...found.values()], { heads: ['Subject', 'Issuer', 'Valid', 'Observed on'], many: 'certificates', text: c => [text(c.subject), text(c.issuer), ...list(c.sans).map(text), ...c.on].join(' '), sort: { subject: ['Subject', by(c => c.subject)], end: ['Valid until', by(c => c.valid_to)] },
            row: c => { const body = rows([['SHA-256', copied(text(c.sha256), 'SHA-256'), true], ['Names', list(c.sans).length ? { html: c.sans.slice(0, 100).map(linked).join(', ') } : '']]); return `<tr><td class="shx-wide">${cell(text(c.subject))}${body ? more('Details', body) : ''}</td><td>${cell(text(c.issuer))}</td><td class="shx-time">${esc(time(c.valid_from)) || 'Not stated'}<br>to ${esc(time(c.valid_to)) || 'not stated'}</td><td class="vtr-mono">${esc(O.some(c.on, 4))}</td></tr>`; } });
    }
    function exposure(id, e) {
        if (!e.total) return '';
        const places = list(e.hosts).map(plain).filter(h => h.ip);
        return rows([['Reported files', `${Number(e.total).toLocaleString()}${e.loaded && e.loaded < e.total ? `, ${Number(e.loaded).toLocaleString()} loaded` : ''}`], ['First seen', time(e.first_seen)], ['Last seen', time(e.last_seen)], ['Source', 'Etugen, reported and not verified by MANTIS']])
            + grid(`${id}|categories`, list(e.categories).map(plain), { heads: ['Category by Etugen', 'Loaded files'], many: 'categories', text: c => text(c.name), sort: { size: ['Most files first', (a, b) => b.count - a.count], name: ['Category', by(c => c.name)] }, row: c => `<tr><td class="shx-wide">${esc(text(c.name))}</td><td>${Number(c.count).toLocaleString()}</td></tr>` })
            + (places.length > 1 ? `<h5 class="shx-head">Hosts</h5>${grid(`${id}|places`, places, { heads: ['Host', 'Loaded files'], many: 'hosts', text: h => text(h.ip), sort: { size: ['Most files first', (a, b) => b.count - a.count], host: ['Host', by(h => h.ip)] }, row: h => `<tr><td class="vtr-mono">${linked(h.ip)}</td><td>${Number(h.count).toLocaleString()}</td></tr>` })}` : '')
            + note('One file can have more than one category. MANTIS keeps no names, paths, contents or links of exposed files.');
    }

    function sections(data) {
        const source = plain(data), errors = window.IocSilentPush.errors;
        if (source.error) return O.wrap([['Provider Access & Errors', 'warning', errors([source], NAME)]]);
        const issues = list(source.provider_errors), saved = 'normalized' in source ? plain(source.normalized) : older(source), n = { ...saved, hosts: list(saved.hosts).map(plain), services: list(saved.services).map(plain), registrations: list(saved.registrations).map(plain), exposure: plain(saved.exposure) };
        if (![n.hosts, n.services, n.registrations, list(n.dns), list(n.technologies)].some(x => x.length) && !n.exposure.total) return issues.length ? O.wrap([['Provider Access & Errors', 'warning', errors(issues, NAME)]]) : [];
        const id = `etugen|${text(source.indicator)}|${text(source.collected_at)}|${n.hosts.length}|${label(plain(n.hosts[0]))}`;
        return O.wrap([['Threat Assessment', 'shield', overview(source, n)], ['Threat Hosts', 'list_alt', threats(id, n.hosts)], ['Reported Exposure', 'description', exposure(id, n.exposure)], ['Network & Organization', 'hub', network(id, n.hosts)], ['DNS & WHOIS', 'dns', dns(id, n)], ['Observed Services', 'lan', services(id, n.services)], ['Software & Technology', 'code', software(id, n)],
            ['TLS & Certificates', 'verified_user', certificates(id, n.services)], ['Provider Access & Errors', 'warning', errors(issues, NAME)]]);
    }
    window.IocEtugen = { sections };
})();

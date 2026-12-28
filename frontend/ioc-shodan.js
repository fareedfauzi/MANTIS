/**
 * Shodan results of an IOC lookup: host, services, certificates, reported vulnerabilities, history, searches and domains.
 * Everything here is what Shodan indexed at the time it states. Shodan is contacted only by View History and Load More.
 */
(() => {
    const M = window.MantisUtils, esc = M.escapeHtml, icon = M.icon;
    const { rows, more, table, copyBtn, list, plain, has, count } = window.IocVirusTotal.ui;
    const text = v => typeof v === 'string' ? v.trim() : typeof v === 'number' ? String(v) : '';
    const FIRST = 25;
    const note = html => `<p class="vtr-note">${html}</p>`;
    const pivot = (value, type, label = value) => has(value) ? `<a href="#" class="pivot-link" data-indicator="${esc(value)}" data-type="${esc(type)}">${esc(label)}</a>` : '';
    const search = (field, value) => pivot(`${field}:${/[\s:"]/.test(value) ? JSON.stringify(value) : value}`, 'infra', value);
    const html = value => value ? { html: value } : '';
    const cn = name => text(plain(name).CN || plain(name).cn || plain(name).O || plain(name).o);

    /** Shodan sends UTC times without a zone. A value in another form is shown as it is. */
    const utc = value => { const m = /^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d)/.exec(text(value)); return m ? `${m[1]} ${m[2]} UTC` : text(value); };
    /** Certificate dates look like 20270101000000Z. */
    const certDate = value => { const m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(text(value)); return m ? new Date(Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6])) : null; };
    const day = value => { const d = certDate(value); return d ? d.toISOString().slice(0, 10) : text(value); };
    const newest = (a, b) => text(b.timestamp).localeCompare(text(a.timestamp));

    /** The first rows are visible, the others are one click away. */
    const folded = (heads, items, row, many) => !items.length ? '' : table(heads, items.slice(0, FIRST).map(row).join(''))
        + (items.length > FIRST ? more(`Show the other ${items.length - FIRST} ${many}`, table(heads, items.slice(FIRST).map(row).join(''))) : '');

    /** Lookups saved by older versions hold the answer of Shodan as it was sent. */
    function fromRaw(host) {
        const service = s => {
            const http = plain(s.http), ssl = plain(s.ssl), cert = plain(ssl.cert), print = plain(cert.fingerprint);
            return { ip: s.ip_str || host.ip_str || '', port: s.port, transport: s.transport || 'tcp', timestamp: s.timestamp, product: s.product, version: s.version, cpe: list(s.cpe), banner: text(s.data).slice(0, 4000),
                hostnames: list(s.hostnames), organization: s.org, asn: s.asn, http: { title: http.title, server: http.server, status: http.status, favicon_hash: plain(http.favicon).hash, components: Object.keys(plain(http.components)) },
                ssl: Object.keys(ssl).length ? { subject: cert.subject, issuer: cert.issuer, serial: text(cert.serial), issued: cert.issued, expires: cert.expires, fingerprint_sha256: print.sha256, fingerprint_sha1: print.sha1, jarm: ssl.jarm, ja3s_fingerprint: ssl.ja3s, versions: list(ssl.versions), alpn: list(ssl.alpn) } : {},
                vulnerabilities: Object.entries(plain(s.vulns)).map(([cve, v]) => ({ cve, cvss: plain(v).cvss, summary: plain(v).summary, verified: plain(v).verified })) };
        };
        return { kind: 'host', ip: host.ip_str || '', organization: host.org, isp: host.isp, asn: host.asn, os: host.os, last_update: host.last_update, hostnames: list(host.hostnames), domains: list(host.domains), ports: list(host.ports),
            tags: list(host.tags), location: { country: host.country_name, city: host.city }, services: list(host.data).filter(s => s && typeof s === 'object').map(service),
            vulnerabilities: (Array.isArray(host.vulns) ? host.vulns : Object.keys(plain(host.vulns))).map(cve => ({ cve })) };
    }

    // ---- Services ----
    function tlsOf(s) {
        const ssl = plain(s.ssl);
        // Older versions stored JA3S (32 characters) in the place of JARM (62 characters).
        const mixed = text(ssl.jarm).length === 32;
        return { ...ssl, jarm: mixed ? '' : text(ssl.jarm), ja3s: text(ssl.ja3s_fingerprint) || (mixed ? text(ssl.jarm) : '') };
    }
    function serviceDetails(s) {
        const http = plain(s.http), ssl = tlsOf(s), cloud = plain(s.cloud), ssh = plain(s.ssh_service);
        const offered = list(ssl.versions).filter(v => !String(v).startsWith('-'));
        const facts = rows([
            ['Shodan module', s.module], ['Extra information', s.info], ['Device type', s.devicetype], ['Operating system', s.os],
            ['CPE', html(list(s.cpe).map(c => pivot(c, 'infra')).join('<br>')), true],
            ['HTTP status', http.status], ['Web technologies', list(http.components).join(', ')],
            ['Favicon hash', html(has(http.favicon_hash) ? search('http.favicon.hash', text(http.favicon_hash)) : ''), true], ['HTML hash', html(has(http.html_hash) ? search('http.html_hash', text(http.html_hash)) : ''), true],
            ['TLS versions accepted', offered.join(', ')], ['TLS session', [text(ssl.protocol), text(ssl.cipher), has(ssl.cipher_bits) ? `${ssl.cipher_bits} bits` : ''].filter(Boolean).join(', ')], ['ALPN', list(ssl.alpn).join(', ')],
            ['JARM', html(ssl.jarm ? `${search('ssl.jarm', ssl.jarm)} ${copyBtn(ssl.jarm, 'JARM')}` : ''), true], ['JA3S', html(ssl.ja3s ? `${esc(ssl.ja3s)} ${copyBtn(ssl.ja3s, 'JA3S')}` : ''), true],
            ['SSH host key', ssh.fingerprint, true], ['HASSH', ssh.hassh, true], ['Cloud', [cloud.provider, cloud.service, cloud.region].filter(Boolean).join(', ')], ['Tags', list(s.tags).join(', ')], ['Host names', list(s.hostnames).join(', ')],
        ]);
        const banner = text(s.banner);
        return facts || banner ? more('Details', `${facts}${banner ? `<h5 class="shx-head">Banner</h5><pre class="shx-banner">${esc(banner)}</pre>` : ''}`) : '';
    }
    function serviceRow(s, withHost) {
        const http = plain(s.http), ssl = tlsOf(s), product = [s.product, s.version].map(text).filter(Boolean).join(' '), subject = cn(ssl.subject);
        return `<tr>${withHost ? `<td class="vtr-mono">${pivot(s.ip, 'ip')}${text(s.organization) ? `<small>${esc(s.organization)}</small>` : ''}</td>` : ''}
            <td class="shx-port">${esc(s.port ?? '')}/${esc(s.transport || 'tcp')}</td>
            <td class="shx-wide">${esc(product) || '<span class="vtr-muted">Not identified</span>'}${text(http.title) ? `<small>Title: ${search('http.title', text(http.title))}</small>` : ''}${text(http.server) ? `<small>Server: ${search('http.server', text(http.server))}</small>` : ''}${subject ? `<small>Certificate: ${esc(subject)}</small>` : ''}${serviceDetails(s)}</td>
            <td class="shx-time">${esc(utc(s.timestamp)) || 'Not stated'}</td></tr>`;
    }
    const serviceTable = (services, withHost = false) => folded([...(withHost ? ['Host'] : []), 'Port', 'Service', 'Observed'], services, s => serviceRow(s, withHost), 'services');

    // ---- Certificates ----
    function certificates(services) {
        const found = new Map();
        services.forEach(s => {
            const ssl = tlsOf(s), id = text(ssl.fingerprint_sha256) || text(ssl.fingerprint_sha1) || [text(ssl.serial), cn(ssl.issuer), cn(ssl.subject)].join('|');
            if (id.replace(/\|/g, '') === '') return;
            if (!found.has(id)) found.set(id, { ssl, ports: new Set() });
            found.get(id).ports.add(s.port);
        });
        return [...found.values()];
    }
    function validity(ssl) {
        const from = certDate(ssl.issued), to = certDate(ssl.expires), now = Date.now();
        if (to && to < now) return M.badge('high', 'Expired', 'By the dates in the certificate, compared with today');
        if (from && from > now) return M.badge('medium', 'Not valid yet', 'By the dates in the certificate, compared with today');
        if (to) return M.badge('neutral', 'Within its dates', 'By the dates in the certificate, compared with today. This does not check the chain or a revocation.');
        return ssl.expired === true ? M.badge('high', 'Expired', 'As reported by Shodan') : '<span class="vtr-muted">Not stated</span>';
    }
    function certRow({ ssl, ports }) {
        const names = list(ssl.names), sha = text(ssl.fingerprint_sha256), full = name => Object.entries(plain(name)).map(([k, v]) => `${k}=${v}`).join(', ');
        const facts = rows([['Subject', full(ssl.subject)], ['Issuer', full(ssl.issuer)], ['SHA-256', html(sha ? `${search('ssl.cert.fingerprint', sha)} ${copyBtn(sha, 'SHA-256')}` : ''), true], ['SHA-1', ssl.fingerprint_sha1, true],
            ['Serial number', html(text(ssl.serial) ? search('ssl.cert.serial', text(ssl.serial)) : ''), true], ['Public key', [text(ssl.pubkey_type).toUpperCase(), has(ssl.pubkey_bits) ? `${ssl.pubkey_bits} bits` : ''].filter(Boolean).join(', ')], ['Signature', ssl.signature_algorithm],
            ['Names', html(names.map(n => pivot(n, 'domain')).join(', '))]]);
        return `<tr><td class="shx-wide">${text(plain(ssl.subject).CN || plain(ssl.subject).cn) ? search('ssl.cert.subject.cn', cn(ssl.subject)) : esc(cn(ssl.subject)) || '<span class="vtr-muted">No subject</span>'}${more('Details', facts)}</td>
            <td>${esc(cn(ssl.issuer)) || 'Not stated'}</td><td class="shx-time">${esc(day(ssl.issued)) || 'Not stated'}<br>to ${esc(day(ssl.expires)) || 'not stated'}</td><td>${validity(ssl)}</td><td class="shx-port">${esc([...ports].join(', '))}</td></tr>`;
    }

    // ---- Vulnerabilities ----
    const VERIFIED = v => v.verified === true ? M.badge('medium', 'Verified by Shodan', 'Shodan confirmed the issue during its scan. This is no proof that it can be exploited today.')
        : v.verified === false ? M.badge('neutral', 'Implied by version', 'Shodan derived this from the reported product version. A patch that keeps the version is not visible.') : '<span class="vtr-muted">Not stated</span>';
    const percent = v => typeof v === 'number' ? `${(v * 100).toFixed(1)}%` : '';
    function vulnRow(v) {
        const refs = list(v.references).map(u => M.safeUrl(u)).filter(Boolean);
        const facts = `${text(v.summary) ? `<p class="shx-text">${esc(v.summary)}</p>` : ''}${refs.length ? `<p class="shx-text">${refs.map(u => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(u)}</a>`).join('<br>')}</p>` : ''}`;
        return `<tr><td class="shx-cve"><a href="#" class="pivot-keyword-link" data-kw="${esc(v.cve)}" data-kwtype="cve">${esc(v.cve)}</a>${facts ? more('Details', facts) : ''}</td>
            <td>${VERIFIED(v)}</td><td>${has(v.cvss) ? `${esc(v.cvss)}${has(v.cvss_version) ? `<small>CVSS ${esc(v.cvss_version)}</small>` : ''}` : 'Not stated'}</td><td>${esc(percent(v.epss)) || 'Not stated'}</td>
            <td>${v.kev === true || v.kev === 1 ? 'Listed' : has(v.kev) ? 'Not listed' : 'Not stated'}</td><td class="shx-port">${esc(list(v.ports).join(', '))}</td></tr>`;
    }
    function vulnerabilities(norm) {
        const found = list(norm.vulnerabilities).filter(v => v && v.cve);
        if (!found.length) return note(norm.vulnerabilities_reported === false ? 'This answer has no vulnerability field. Shodan can leave it out for some plans, so this does not mean that there are none.' : 'Shodan reports no vulnerabilities for the indexed services. This does not show that the host has none.');
        const sorted = [...found].sort((a, b) => (b.verified === true) - (a.verified === true) || (Number(b.cvss) || 0) - (Number(a.cvss) || 0) || String(a.cve).localeCompare(b.cve));
        const verified = found.filter(v => v.verified === true).length, total = Number(norm.vulnerabilities_total) || found.length;
        return `${note(`${count(total, 'vulnerability', 'vulnerabilities')} linked to this host, ${verified} verified by Shodan. An entry without verification usually follows from the product version and can be wrong. None of them is a confirmed way to attack the host.${total > found.length ? ` The first ${found.length} are shown.` : ''}`)}
            ${folded(['CVE', 'Basis', 'CVSS', 'EPSS', 'CISA KEV', 'Ports'], sorted, vulnRow, 'vulnerabilities')}`;
    }

    // ---- Host ----
    const place = l => [l?.city, l?.country].map(text).filter(Boolean).join(', ');
    function overview(norm, data) {
        const services = list(norm.services), ports = [...new Set([...list(norm.ports), ...services.map(s => s.port)])].filter(has).sort((a, b) => a - b), tags = list(norm.tags);
        const names = list(norm.hostnames), domains = list(norm.domains), links = (values, type) => html(values.slice(0, 12).map(v => pivot(v, type)).join(', ') + (values.length > 12 ? more(`${values.length - 12} more`, values.slice(12).map(v => pivot(v, type)).join(', ')) : ''));
        return `${rows([['Organization', text(norm.organization) || 'Not stated'], ['Provider', text(norm.isp) || 'Not stated'], ['Network', html(text(norm.asn) ? pivot(norm.asn, 'infra') : 'Not stated')], ['Location by IP address', place(norm.location) || 'Not stated'], ['Operating system', text(norm.os) || 'Not identified'],
            ['Last indexed', utc(norm.last_update) || 'Not stated'], ['Ports', html(ports.map(p => search('port', String(p))).join(', ') || 'Not stated')], ['Host names', names.length ? links(names, 'domain') : 'None reported'], ['Domains', domains.length ? links(domains, 'domain') : 'None reported'], ['Tags', tags.join(', ')]])}
            ${note(`Shodan scans the internet at intervals. These are its last indexed observations, not the current state of the host, and no sign of malicious use.${data?.cached ? ` This answer was collected ${esc(utc(data.collected_at))} and came from the memory of MANTIS.` : ''}`)}`;
    }
    const slot = body => `<div class="shx-slot" aria-live="polite">${body}</div>`;
    const historyStart = ip => slot(`<div class="ghx-actions"><button type="button" class="sigma-btn-secondary hd-small" data-shx="history" data-ip="${esc(ip)}">${icon('history')} View History</button><span class="vtr-muted">Loads all earlier observations with one request to Shodan.</span></div>`);

    /** Observations by day, newest first. The last one of every port is marked, because the sections above show it. */
    function historyHtml(norm) {
        const services = [...list(norm.services)].sort(newest), last = new Set(), days = new Map();
        services.forEach(s => {
            const port = `${s.port}/${s.transport}`, date = text(s.timestamp).slice(0, 10) || 'Without a date';
            if (!days.has(date)) days.set(date, []);
            days.get(date).push({ ...s, latest: !last.has(port) });
            last.add(port);
        });
        if (!services.length) return note('Shodan has no earlier observations of this host.');
        const all = [...days], dated = all.filter(([d]) => /^\d/.test(d));
        const line = s => `<tr><td class="shx-port">${esc(s.port ?? '')}/${esc(s.transport || 'tcp')}</td><td class="shx-wide">${esc([s.product, s.version].map(text).filter(Boolean).join(' ')) || '<span class="vtr-muted">Not identified</span>'}${cn(plain(s.ssl).subject) ? `<small>Certificate: ${esc(cn(s.ssl.subject))}</small>` : ''}${serviceDetails(s)}</td>
            <td class="shx-time">${esc(utc(s.timestamp).slice(11)) || ''}</td><td>${s.latest ? M.badge('info', 'Latest for this port', 'The newest observation of this port that Shodan has indexed') : 'Earlier'}</td></tr>`;
        const group = ([date, items], open) => more(date, table(['Port', 'Service', 'Time', 'Position'], items.map(line).join('')), count(items.length, 'observation'), open);
        const cut = list(norm.truncated_fields).length;
        return `${note(`${count(services.length, 'observation')} on ${count(days.size, 'day')}${dated.length ? `, from ${esc(dated[dated.length - 1][0])} to ${esc(dated[0][0])}` : ''}. An earlier observation shows what was there on that day, not what runs today.${cut ? ' Shodan left out large fields of old banners.' : ''}`)}
            ${all.slice(0, 10).map((g, i) => group(g, i === 0)).join('')}${all.length > 10 ? more(`Show the other ${all.length - 10} days`, all.slice(10).map(g => group(g, false)).join('')) : ''}`;
    }
    function hostSections(norm, data) {
        const services = [...list(norm.services)].sort((a, b) => a.port - b.port || newest(a, b)), certs = certificates(services);
        return [{ title: 'Overview', icon: 'public', html: overview(norm, data) },
            { title: 'Services', icon: 'lan', html: serviceTable(services) || note('The answer holds no service details.') },
            { title: 'Certificates', icon: 'verified_user', html: certs.length ? folded(['Subject', 'Issuer', 'Valid', 'Validity', 'Ports'], certs, certRow, 'certificates') : note('No indexed service of this host presented a certificate.') },
            { title: 'Provider-reported Vulnerabilities', icon: 'bug_report', html: vulnerabilities(norm) },
            { title: 'Historical Observations', icon: 'history', html: norm.kind === 'host_history' ? historyHtml(norm) : norm.ip ? historyStart(norm.ip) : note('Not available for this record.') }];
    }

    // ---- Search and domain ----
    const facetTable = facets => {
        const groups = Object.entries(plain(facets)).filter(([, r]) => list(r).length);
        return groups.length ? more('Distribution of all matches', groups.map(([name, values]) => `<h5 class="shx-head">${esc(name)}</h5>${table(['Value', 'Matches'], values.slice(0, 10).map(v => `<tr><td class="shx-wide">${esc(v.value)}</td><td>${Number(v.count || 0).toLocaleString()}</td></tr>`).join(''))}`).join('')) : '';
    };
    function nextPage(norm) {
        const page = Number(norm.pagination?.page || norm.page || 1);
        return norm.pagination?.has_more ? slot(`<div class="ghx-actions"><button type="button" class="sigma-btn-secondary hd-small" data-shx="page" data-query="${esc(norm.query)}" data-page="${page + 1}">Load More</button><span class="vtr-muted">Up to 100 more matches. Shodan charges one query credit for a further page.</span></div>`) : '';
    }
    const searchHtml = norm => {
        const matches = list(norm.matches), page = Number(norm.pagination?.page || norm.page || 1);
        return `${page > 1 ? `<h5 class="shx-head">Page ${page}</h5>` : `${rows([['Query', norm.query, true], ['Matches in Shodan', Number(norm.total ?? matches.length).toLocaleString()], ['Loaded', matches.length.toLocaleString()]])}${facetTable(norm.facets)}`}
            ${serviceTable(matches, true) || note('No matches on this page.')}${nextPage(norm)}`;
    };
    function domainSections(norm, data) {
        const dns = plain(norm.dns_domain), found = plain(norm.search), domain = text(dns.domain) || text(norm.domain), names = list(dns.subdomains), records = list(dns.records), ips = list(dns.resolved_ips), failed = list(data.partial_errors);
        const full = name => name ? `${name}.${domain}` : domain;
        const row = r => `<tr><td class="shx-wide vtr-mono">${pivot(r.full_name || full(r.subdomain), 'domain')}</td><td>${esc(r.type)}</td><td class="shx-wide vtr-mono">${/^A{1,4}$/.test(r.type) ? pivot(r.value, 'ip') : esc(r.value)}</td><td class="shx-time">${esc(utc(r.last_seen)) || 'Not stated'}</td></tr>`;
        const total = Number(dns.total_subdomains) || names.length;
        const problem = failed.map(f => note(`${esc(f.part)} could not be loaded: ${esc(f.error)}`)).join('');
        const sections = [{ title: 'Domain and DNS', icon: 'dns', html: `${problem}${rows([['Domain', domain], ['Subdomains', dns.domain ? total.toLocaleString() : ''], ['Addresses in the records', html(ips.slice(0, 30).map(i => pivot(i, 'ip')).join(', '))]])}
            ${names.length ? more('Subdomains', `<p class="shx-text">${names.map(n => pivot(full(n), 'domain')).join(', ')}</p>${total > names.length ? note(`The first ${names.length} of ${total.toLocaleString()} are shown.`) : ''}`) : ''}
            ${folded(['Name', 'Type', 'Value', 'Last seen'], records, row, 'records') || (failed.some(f => /DNS/.test(f.part)) ? '' : note('Shodan has no DNS records of this domain.'))}${dns.more ? note('Shodan has more records than this first page.') : ''}` }];
        if (list(found.matches).length) sections.push({ title: 'Hosts with this Name', icon: 'lan', html: searchHtml(found) });
        return sections;
    }

    /** Sections of a lookup, or nothing when the answer holds no record. */
    const sections = data => sectionsOf(data).map(s => ({ ...s, html: `<div class="vtr shx">${s.html}</div>` }));
    function sectionsOf(data) {
        const norm = plain(data?.normalized), found = plain(plain(data?.host_search).normalized), raw = plain(data?.host || (list(data?.data).length ? data : null));
        const isDomain = norm.kind === 'domain' || norm.dns_domain || data?.dns_domain;
        if (isDomain) {
            const full = norm.dns_domain ? norm : { ...norm, dns_domain: data.dns_domain }, dns = plain(full.dns_domain), hits = plain(full.search).matches ? full.search : found;
            return list(dns.subdomains).length || list(dns.records).length || list(hits.matches).length ? domainSections({ ...full, search: hits }, data) : [];
        }
        if (/^host/.test(norm.kind || '') && (list(norm.services).length || list(norm.ports).length || text(norm.last_update))) return hostSections(norm, data);
        const hits = norm.kind === 'search' || norm.matches ? norm : found;
        if (list(hits.matches).length) return [{ title: 'Search Results', icon: 'search', html: `${searchHtml(hits)}${note('A match shows what Shodan indexed at the stated time. It is no sign of malicious use.')}` }];
        return raw.ip_str || list(raw.data).length ? hostSections(fromRaw(raw), data) : [];
    }

    async function load(button) {
        const holder = button.closest('.shx-slot'), history = button.dataset.shx === 'history';
        const body = history ? { kind: 'history', ip: button.dataset.ip } : { kind: 'search-page', query: button.dataset.query, page: Number(button.dataset.page) };
        button.disabled = true;
        holder.querySelector('[role="alert"]')?.remove();
        const fail = message => { button.disabled = false; holder.insertAdjacentHTML('beforeend', `<p class="vtr-note" role="alert">${esc(message)}</p>`); };
        try {
            const response = await fetch(`${API_BASE}/api/shodan-lazy`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...body, shodan_key: localStorage.getItem('ioc_shodan_key') || '' }) });
            const data = await response.json();
            if (!response.ok) return fail(typeof data.detail === 'string' ? data.detail : `The request failed (HTTP ${response.status}).`);
            if (data.lookup_status === 'no_records') return void (holder.innerHTML = note('Shodan has no further observations.'));
            if (data.error) return fail(data.error);
            holder.innerHTML = history ? historyHtml(plain(data.normalized)) : searchHtml(plain(data.normalized));
        } catch { fail('MANTIS could not be reached.'); }
    }

    // ---- Settings ----
    const credits = (left, limit) => !has(left) ? 'Not stated' : has(limit) && limit >= 0 ? `${left.toLocaleString()} left, limit ${limit.toLocaleString()}` : `${left.toLocaleString()} left`;
    function accessHtml(state) {
        const limits = plain(state.limits);
        return `<div class="vtr">${state.checked_at ? rows([['Plan', state.plan || 'Not stated'], ['Query credits', credits(state.query_credits, limits.query_credits)], ['Scan credits, not used by MANTIS', credits(state.scan_credits, limits.scan_credits)], ['Last successful check', utc(state.checked_at)]]) : ''}
            ${state.error ? `<p class="vtr-note" role="alert">${esc(state.error)}</p>` : ''}${note('The numbers are from the last check. Shodan states a plan and credits, but not which lookups the plan covers, so only a lookup shows that. IP lookups need at least a Shodan Membership. Searches with a filter and further pages cost query credits.')}</div>`;
    }
    const access = async method => {
        const response = await fetch(`${API_BASE}/api/shodan/access`, { method, headers: { 'X-Shodan-Key': localStorage.getItem('ioc_shodan_key') || '' } });
        const data = await response.json();
        return response.ok ? data : { error: typeof data.detail === 'string' ? data.detail : 'The check failed.' };
    };
    async function checkAccess(button) {
        const box = document.getElementById('shodan-access');
        button.disabled = true;
        box.innerHTML = '<p class="vtr-note" role="status">Checking access...</p>';
        try { box.innerHTML = accessHtml(await access('POST')); } catch { box.innerHTML = accessHtml({ error: 'MANTIS could not be reached.' }); }
        button.disabled = false;
    }
    document.addEventListener('click', event => {
        const button = event.target.closest?.('[data-shx]');
        if (button) button.dataset.shx === 'access' ? checkAccess(button) : load(button);
    });
    /** Shows the last check when the settings open. This sends no request to Shodan. */
    document.addEventListener('DOMContentLoaded', () => {
        const box = document.getElementById('shodan-access');
        if (box) new IntersectionObserver((entries, observer) => {
            if (!entries.some(e => e.isIntersecting)) return;
            observer.disconnect();
            access('GET').then(state => { if (state.checked_at && !box.innerHTML) box.innerHTML = accessHtml(state); }).catch(() => {});
        }).observe(box.parentElement);
    });
    window.IocShodan = { sections, historyHtml, searchHtml, accessHtml };
})();

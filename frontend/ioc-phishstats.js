/**
 * PhishStats results: reported phishing addresses as one table, with the hosting data of the records. Shared parts are in ioc-observations.js.
 * Reported addresses are shown defanged and never as links. Nothing here sends a request.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, list, plain, has, count, copyBtn } = window.IocVirusTotal.ui;
    const { cell, copied, note, muted, time, grid, uniq, cleanUrl, pivot, wrap, bars } = O, NAME = 'PhishStats';
    const MAIL = /[^\s@<>"'(),;:/=]+@[^\s@<>"'(),;:/=]+\.[a-z]{2,}/gi, text = v => (Array.isArray(v) ? v.map(text).filter(Boolean).join(', ') : O.flat(v)).slice(0, 2000).replace(MAIL, 'REDACTED');
    const MATCH = { url: 'Same URL', host: 'Same host', domain: 'Same domain', ip: 'Same IP address', other: 'Not confirmed' };
    const number = v => typeof v === 'number' && Number.isFinite(v) ? v : /^-?\d+(\.\d+)?$/.test(String(v ?? '').trim()) ? Number(v) : null;
    const stamp = v => { const m = /^(\d{4}-\d\d-\d\d)(?:[ T](\d\d:\d\d:\d\d)(?:\.\d+)?\s*([+-]\d\d:?\d\d)?)?/.exec(text(v)); if (!m || !m[2]) return m ? m[1] : ''; const at = new Date(`${m[1]}T${m[2]}${m[3] || 'Z'}`); return Number.isNaN(at.getTime()) ? '' : `${at.toISOString().slice(0, 19)}Z`; };

    /** Older lookups: { exact, related, records } with the score as `confidence`. The links they hold were made up by MANTIS and are not shown. */
    function older(r, query, exact) {
        const m = plain(r.metadata), same = v => text(v).toLowerCase() === query.toLowerCase();
        return { id: r.provider_record_id, url: r.url, host: r.host, domain: r.domain, match: exact ? 'url' : same(r.host) ? 'host' : same(r.domain) ? 'domain' : same(r.ip) ? 'ip' : 'other', score: r.confidence ?? r.score, time: r.first_seen, updated: r.last_seen, title: r.title, tags: r.tags, ip: r.ip, asn: r.asn, country_code: r.countrycode, country: r.countryname,
            http_code: m.http_code, http_server: m.http_server, technology: m.technology, ssl_subject: m.ssl_subject, ssl_issuer: m.ssl_issuer, ssl_fingerprint: m.ssl_fingerprint, seen: { ip: m.n_times_seen_ip, host: m.n_times_seen_host, domain: m.n_times_seen_domain } };
    }
    function read(row) {
        const r = plain(row), out = Object.fromEntries(['id', 'host', 'domain', 'title', 'ip', 'asn', 'bgp', 'isp', 'country_code', 'country', 'region', 'city', 'http_code', 'http_server', 'technology', 'ssl_subject', 'ssl_issuer', 'ssl_fingerprint'].map(k => [k, text(r[k])]));
        const seen = plain(r.seen);
        return { ...out, url: cleanUrl(r.url), match: MATCH[r.match] ? r.match : 'other', score: number(r.score), time: stamp(r.time), updated: stamp(r.updated), tags: list(r.tags).map(text).filter(Boolean), age: number(r.domain_age_days), seen: Object.fromEntries(['ip', 'host', 'domain'].map(k => [k, number(seen[k])])) };
    }
    const place = r => r.country || r.country_code, status = r => /^\d{3}$/.test(r.http_code) ? r.http_code : 'Not stated';
    const range = r => r.score === null ? 'No score' : `${Math.floor(r.score)} to under ${Math.floor(r.score) + 1}`;
    const by = pick => (a, b) => String(pick(a)).localeCompare(String(pick(b)), undefined, { numeric: true });
    function median(values) { const v = [...values].sort((a, b) => a - b), at = Math.floor(v.length / 2); return v.length ? v.length % 2 ? v[at] : Math.round((v[at - 1] + v[at]) / 2 * 100) / 100 : null; }
    /** Records with the same value of one field, the largest group first. */
    function groups(records, of) {
        const map = new Map();
        records.forEach(r => { const key = of(r); if (key) map.set(key, [...(map.get(key) || []), r]); });
        return [...map].map(([name, items]) => ({ name, items, count: items.length })).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
    }

    function overview(data, n, records) {
        const scores = records.map(r => r.score).filter(s => s !== null), times = records.map(r => r.time).filter(Boolean).sort(), distinct = of => uniq(records.map(of)).length;
        return rows([['Loaded records', records.length.toLocaleString()], ['Unique URLs in them', distinct(r => r.url).toLocaleString()], ['Highest score', scores.length ? String(Math.max(...scores)) : 'Not stated'], ['Median score', scores.length ? String(median(scores)) : ''], ['Hosting IP addresses', distinct(r => r.ip) || ''], ['Networks (ASN)', distinct(r => r.asn) || ''],
            ['Earliest loaded record', time(times[0])], ['Latest loaded record', time(times[times.length - 1])], ['Coverage', n.incomplete ? `Incomplete, the newest ${n.limit} records` : has(n.limit) ? 'All records that were returned' : ''], ['Access', data.authenticated === false ? 'Without an API key' : ''], ['Collected by MANTIS', data.collected_at ? O.collected(data) : '']])
            + note('PhishStats lists addresses that were reported as phishing earlier. A record does not show that a page is still online, and a missing record does not show that an address is safe.')
            + note('The score is calculated by PhishStats. Its documentation names no scale and no threshold, so MANTIS shows the number unchanged. Statistics on this page describe the loaded records only.')
            + (n.incomplete ? note('The lookup stops at this number of records, so more can exist. PhishStats does not state a total.') : '') + (n.unread ? note(`${count(n.unread, 'record')} could not be read and ${n.unread === 1 ? 'is' : 'are'} not shown.`) : '');
    }
    const detail = r => rows([['Reported URL', r.url ? { html: `${esc(M.defangIoc(r.url))} ${copyBtn(M.defangIoc(r.url), 'defanged URL')}` } : '', true], ['Host', M.defangIoc(r.host), true], ['Domain', M.defangIoc(r.domain), true], ['Page title', r.title], ['Score of PhishStats', r.score === null ? '' : String(r.score)], ['Added to PhishStats', time(r.time)], ['Record changed', time(r.updated) && `${time(r.updated)}. This does not show that the page was online then.`],
        ['Domain age when recorded', r.age === null ? '' : count(r.age, 'day')], ['Tags', r.tags.join(', ')], ['Hosting IP address', r.ip ? { html: pivot(r.ip, 'ip') } : '', true], ['Network', [O.asn(r.asn), r.isp].filter(Boolean).join(' ')], ['BGP', r.bgp, true], ['Location by IP address', uniq([r.city, r.region, place(r)]).join(', ')], ['HTTP status', r.http_code], ['HTTP server', r.http_server], ['Technologies', r.technology],
        ['TLS subject', r.ssl_subject], ['TLS issuer', r.ssl_issuer], ['TLS fingerprint', copied(r.ssl_fingerprint, 'fingerprint'), true], ['Record ID', r.id, true]]);
    function reported(id, records) {
        const head = (all, chosen) => {
            const scored = groups(all, range).map(g => ({ value: g.name, label: g.name === 'No score' ? 'None' : g.name.split(' ')[0], count: g.count, at: g.items[0].score === null ? Infinity : Math.floor(g.items[0].score) })).sort((a, b) => a.at - b.at);
            const years = groups(all, r => r.time.slice(0, 4)).map(g => ({ value: g.name, label: g.name, count: g.count })).sort((a, b) => a.label.localeCompare(b.label));
            return bars('Loaded records by score of PhishStats', 'score', scored, chosen, 'records') + bars('Loaded records by the year they were added', 'year', years, chosen, 'records');
        };
        return grid(id, records, { heads: ['Added (UTC)', 'Match', 'Reported URL', 'Score', 'HTTP', 'Hosting'], many: 'records', always: true, head, detail, date: r => r.time.slice(0, 10), text: r => [r.url, r.host, r.domain, r.title, r.ip, r.asn, r.isp, place(r), ...r.tags].join(' '),
            filters: [{ key: 'match', label: 'Matches', of: r => MATCH[r.match] }, { key: 'score', label: 'Scores', of: range }, { key: 'year', label: 'Years', of: r => r.time.slice(0, 4) || 'No date' }, { key: 'country', label: 'Countries', of: r => place(r) || 'Not stated' }, { key: 'http', label: 'HTTP statuses', of: status }],
            sort: { newest: ['Newest first', (a, b) => b.time.localeCompare(a.time)], oldest: ['Oldest first', (a, b) => (a.time || '~').localeCompare(b.time || '~')], score: ['Highest score first', (a, b) => (b.score ?? -Infinity) - (a.score ?? -Infinity)], url: ['URL', by(r => r.url)] },
            row: (r, toggle) => `<tr><td class="shx-time cap-time">${toggle}${cell(time(r.time).replace(' UTC', ''))}</td><td>${esc(MATCH[r.match])}</td><td class="shx-wide"><span class="vtr-mono">${esc(M.defangIoc(r.url)) || muted('Not stated')}</span>${r.title ? `<small>${esc(r.title)}</small>` : ''}</td><td>${r.score === null ? muted('None') : esc(r.score)}</td><td>${cell(r.http_code)}</td><td class="vtr-mono">${pivot(r.ip, 'ip') || muted('Not stated')}${place(r) ? `<small>${esc(place(r))}</small>` : ''}</td></tr>` });
    }
    const top = values => Math.max(...values.filter(v => v !== null)), seenOf = (items, key) => items.some(r => r.seen[key] !== null) ? top(items.map(r => r.seen[key])).toLocaleString() : '';
    function hosting(id, records) {
        const names = (items, of) => uniq(items.map(of)).slice(0, 3).join(', '), ips = groups(records, r => r.ip), nets = groups(records, r => r.asn || r.isp), places = groups(records, place), sort = { n: ['Most records first', (a, b) => b.count - a.count], name: ['Name', by(g => g.name)] };
        const table = (part, title, items, heads, row) => items.length ? `<h5 class="shx-head">${title}</h5>${grid(`${id}|${part}`, items, { heads, many: 'entries', text: g => [g.name, ...uniq(g.items.map(r => `${r.asn} ${r.isp} ${place(r)}`))].join(' '), sort, row })}` : '';
        return table('ips', 'Hosting IP addresses', ips, ['IP address', 'Network', 'Location by IP address', 'Loaded records'], g => `<tr><td class="vtr-mono">${pivot(g.name, 'ip')}</td><td class="shx-wide">${cell([O.asn(names(g.items, r => r.asn)), names(g.items, r => r.isp)].filter(Boolean).join(' '))}</td><td>${cell(names(g.items, r => uniq([r.city, r.region, place(r)]).join(', ')))}</td><td>${g.count}</td></tr>`)
            + table('nets', 'Networks', nets, ['ASN', 'Provider', 'IP addresses', 'Loaded records'], g => `<tr><td>${cell(O.asn(names(g.items, r => r.asn)))}</td><td class="shx-wide">${cell(names(g.items, r => r.isp))}</td><td>${uniq(g.items.map(r => r.ip)).length}</td><td>${g.count}</td></tr>`)
            + (places.length > 1 ? `<h5 class="shx-head">Countries of the hosting addresses</h5>${M.rankList(places.slice(0, 10), { name: g => M.country(g.name), denominator: records.length })}${places.length > 10 ? note(`${places.length - 10} more countries are in the filter of the table above.`) : ''}` : '') + (ips.length || places.length ? note('Locations come from the IP address of the server. They say nothing about who runs the page or where that person is.') : '');
    }
    function website(id, records) {
        const servers = groups(records, r => r.http_server), tech = groups(records, r => r.technology), certs = groups(records, r => r.ssl_fingerprint || [r.ssl_subject, r.ssl_issuer].filter(Boolean).join(' / ')), simple = (part, title, items, name) => items.length ? `<h5 class="shx-head">${title}</h5>${grid(`${id}|${part}`, items, { heads: [name, 'Loaded records'], many: 'entries', text: g => g.name, sort: { n: ['Most records first', (a, b) => b.count - a.count] }, row: g => `<tr><td class="shx-wide">${esc(g.name)}</td><td>${g.count}</td></tr>` })}` : '';
        return simple('server', 'HTTP servers', servers, 'Server') + simple('tech', 'Reported technologies', tech, 'Technologies')
            + (certs.length ? `<h5 class="shx-head">TLS certificates</h5>${grid(`${id}|tls`, certs, { heads: ['Subject', 'Issuer', 'Fingerprint', 'Loaded records'], many: 'certificates', text: g => [g.name, g.items[0].ssl_subject, g.items[0].ssl_issuer].join(' '), sort: { n: ['Most records first', (a, b) => b.count - a.count] }, row: g => { const r = g.items[0]; return `<tr><td class="shx-wide">${cell(r.ssl_subject)}</td><td class="shx-wide">${cell(r.ssl_issuer)}</td><td class="shx-wide vtr-mono">${r.ssl_fingerprint ? copied(r.ssl_fingerprint, 'fingerprint').html : muted('Not stated')}</td><td>${g.count}</td></tr>`; } })}` : '')
            + (servers.length || tech.length || certs.length ? note('What PhishStats stored when it recorded the pages. It can have changed since then.') : '');
    }
    function recurrence(id, records) {
        const found = [['ip', 'IP address', r => r.ip], ['host', 'Host', r => r.host], ['domain', 'Domain', r => r.domain]].flatMap(([key, kind, of]) => groups(records.filter(r => r.seen[key] !== null), of).map(g => ({ kind, name: g.name, seen: seenOf(g.items, key), n: top(g.items.map(r => r.seen[key])), count: g.count })));
        return found.length ? grid(`${id}|seen`, found, { heads: ['Value', 'Kind', 'Seen, according to PhishStats', 'Loaded records'], many: 'values', filters: [{ key: 'kind', label: 'Kinds', of: g => g.kind }], text: g => g.name, sort: { seen: ['Most often seen first', (a, b) => b.n - a.n], name: ['Name', by(g => g.name)] }, row: g => `<tr><td class="shx-wide vtr-mono">${esc(M.defangIoc(g.name))}</td><td>${g.kind}</td><td>${g.seen}</td><td>${g.count}</td></tr>` })
            + note('PhishStats counts over all of its records. If loaded records of one value state different counts, the highest is shown.') : '';
    }

    function sections(source) {
        const data = plain(source), errors = window.IocSilentPush.errors;
        if (data.error) return wrap([['Provider Access & Errors', 'warning', errors([data], NAME)]]);
        const n = plain(data.normalized), query = text(data.query), raw = 'normalized' in data ? list(n.records) : [...list(data.exact).map(r => older(plain(r), query, true)), ...[...list(data.related), ...list(data.records)].map(r => older(plain(r), query, false))];
        const records = [...new Map(raw.map(read).filter(r => r.url || r.id).map(r => [r.id ? `id:${r.id}` : JSON.stringify(r), r])).values()];
        if (!records.length) return [];
        const id = `phishstats|${cleanUrl(data.indicator || query)}|${text(data.collected_at)}|${records.length}|${records[0].id || cleanUrl(records[0].url)}`;
        return wrap([['Overview', 'public', overview(data, n, records)], ['Reported Phishing URLs', 'phishing', reported(id, records)], ['Network, Hosting & Geography', 'hub', hosting(id, records)], ['Website Metadata & TLS Certificates', 'language', website(id, records)], ['Recurrence Statistics', 'history', recurrence(id, records)]]);
    }
    window.IocPhishStats = { sections };
})();

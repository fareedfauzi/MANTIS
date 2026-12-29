/**
 * DNSDumpster results: DNS records, networks, and the banner and certificate metadata that DNSDumpster collected. Shared parts are in ioc-observations.js.
 * Only the button of the domain map sends a request.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, more, list, plain, has, count, copyBtn } = window.IocVirusTotal.ui;
    const { linked, cell, note, grid, uniq } = O, text = v => O.flat(v).slice(0, 4000), NAME = 'DNSDumpster';
    const by = pick => (a, b) => text(pick(a)).localeCompare(text(pick(b)), undefined, { numeric: true });

    /** Older lookups kept the addresses inside each host. Their banners are still there, although older versions did not show them. */
    function older(norm) {
        const records = [], addresses = new Map();
        for (const [kind, hosts] of Object.entries(plain(norm.hosts))) for (const h of list(hosts).map(plain)) {
            const m = /^(\d+)\s+(\S+)$/.exec(text(h.hostname)), name = m ? m[2] : text(h.hostname);
            records.push({ type: text(h.record_type) || kind.toUpperCase(), hostname: name, priority: m ? Number(m[1]) : undefined, target: text(h.target), ips: list(h.ips).map(i => text(plain(i).ip)).filter(Boolean) });
            for (const i of list(h.ips).map(plain)) {
                const known = addresses.get(i.ip) || { ...i, hostnames: [], banners: [] };
                known.hostnames = uniq([...known.hostnames, name]);
                if (Object.keys(plain(i.banners)).length) known.banners = [...known.banners, { ...i.banners, hostnames: [name] }];
                addresses.set(i.ip, known);
            }
        }
        return { ...norm, records, addresses: [...addresses.values()].filter(a => a.ip), loaded_a: records.filter(r => r.type === 'A').length };
    }
    function olderCidr(data) {
        return { hosts: list(data.hosts).map(plain).map(h => ({ ...h, ip: text(h.ip) })) };
    }

    const banner = value => { const b = plain(value), https = plain(b.https), http = plain(b.http); return [['HTTP', http], ['HTTPS', https]].map(([kind, v]) => ({ kind, server: text(v.server), title: text(v.title), apps: list(v.apps).map(text).filter(Boolean), cn: text(v.cn), issuer: text(v.issuer), sans: uniq(list(v.sans).map(text)) })).filter(v => v.server || v.title || v.apps.length || v.cn || v.sans.length); };
    function bannerRows(items) {
        const found = new Map();
        for (const item of items) for (const b of banner(item.banner)) {
            const key = [item.ip, item.port, b.kind, b.server, b.title, b.cn, b.apps, b.sans].join('|'), known = found.get(key) || { ...b, ip: item.ip, port: item.port, names: [] };
            known.names = uniq([...known.names, ...item.names]); found.set(key, known);
        }
        return [...found.values()];
    }
    const banners = (id, items) => grid(`${id}|banners`, items, { heads: ['Address', 'Protocol', 'Server', 'Title', 'Certificate'], many: 'banners', text: b => [b.ip, b.kind, b.server, b.title, b.cn, ...b.apps, ...b.sans, ...b.names].join(' '), type: b => b.kind, typeLabel: 'Protocols', sort: { ip: ['Address', by(b => b.ip)], server: ['Server', by(b => b.server)] },
        row: b => `<tr><td class="obx-host vtr-mono">${linked(b.ip)}${b.port ? `<small>Port ${esc(text(b.port))}</small>` : ''}</td><td>${b.kind}</td><td>${cell(b.server)}</td><td class="shx-wide">${cell(b.title)}${(body => body ? more('Details', body) : '')(rows([['Host names', b.names.length ? { html: b.names.map(linked).join(', ') } : ''], ['Technology', b.apps.join(', ')], ['Issuer', b.issuer], ['Certificate names', b.sans.length ? { html: b.sans.map(linked).join(', ') } : '']]))}</td><td class="vtr-mono">${b.cn ? linked(b.cn) : O.muted('Not stated')}</td></tr>` });
    const networks = (id, items) => {
        const found = new Map();
        for (const a of items.filter(a => a.asn || a.asn_name || a.country)) {
            const key = [a.asn, a.asn_name, a.asn_range, a.country].map(text).join('|'), known = found.get(key) || { ...a, ips: [] };
            known.ips = uniq([...known.ips, text(a.ip)]); found.set(key, known);
        }
        return grid(`${id}|networks`, [...found.values()], { heads: ['Network', 'Organization', 'Range', 'Country', 'Addresses'], many: 'networks', text: n => [n.asn, n.asn_name, n.asn_range, n.country, ...n.ips].map(text).join(' '), type: n => text(n.country), typeLabel: 'Countries', sort: { size: ['Addresses, most first', (a, b) => b.ips.length - a.ips.length], name: ['Organization', by(n => n.asn_name)] },
            row: n => `<tr><td>${O.pivot(O.asn(text(n.asn)), 'infra') || O.muted('Not stated')}</td><td class="shx-wide">${cell(text(n.asn_name))}</td><td class="vtr-mono">${cell(text(n.asn_range))}</td><td>${M.country(text(n.country), text(n.country_code)) || cell('')}</td><td class="shx-wide">${count(n.ips.length, 'address', 'addresses')}${more('Show', `<ul class="lkx-names">${n.ips.map(ip => `<li>${linked(ip)}</li>`).join('')}</ul>`)}</td></tr>` });
    };

    const LIMIT = 5 * 1024 * 1024, TYPES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp']);
    function mapImage(answer, domain) {
        const mime = answer.mime || 'image/png', body = String(answer.map || '');
        if (!TYPES.has(mime) || !/^[A-Za-z0-9+/=]+$/.test(body) || body.length > LIMIT * 1.4) return note('The map was not shown, because it is no supported image.');
        return `<img class="dnsd-map" src="data:${mime};base64,${body}" alt="Domain map of ${esc(domain)} by DNSDumpster">${note(`Collected ${esc(O.collected(answer))}.`)}`;
    }

    function sections(data) {
        const source = plain(data);
        if (source.error) return O.wrap([['Provider Access & Errors', 'warning', window.IocSilentPush.errors([source], NAME)]]);
        const saved = plain(source.normalized), collected = ['Collected by MANTIS', O.collected(source)], about = 'DNSDumpster collected these records earlier. They do not show the current state and are no sign of malicious use.';
        if (source.kind === 'banners' || source.cidr) {
            const hosts = list(plain(Array.isArray(source.hosts) ? olderCidr(source) : saved).hosts).map(plain), id = `dnsdumpster|${text(source.cidr)}|${text(source.collected_at)}`;
            const found = bannerRows(hosts.flatMap(h => { const b = list(h.banners).length ? h.banners : [Object.keys(plain(h.banners)).length ? h.banners : { http: { server: h.server, title: h.title, apps: h.apps }, https: h.cn || list(h.sans).length ? { cn: h.cn, sans: h.sans } : {} }]; return b.map(banner => ({ banner, ip: text(h.ip), port: h.port, names: uniq([text(h.hostname), text(h.ptr), ...list(h.hostnames).map(text)]) })); }));
            if (!hosts.length) return [];
            return O.wrap([['Overview', 'public', rows([['Network', text(source.cidr), true], ['Addresses with metadata', uniq(hosts.map(h => text(h.ip))).length.toLocaleString()], collected]) + note(about)], ['Previously Collected Banners & Certificates', 'lan', banners(id, found)], ['Network & Organization', 'hub', networks(id, hosts)]]);
        }
        const norm = 'hosts' in saved ? older(saved) : saved, records = list(norm.records).map(plain), addresses = list(norm.addresses).map(plain), txt = list(norm.txt).map(text).filter(Boolean), domain = text(source.domain) || text(norm.domain), id = `dnsdumpster|${domain}|${text(source.page)}|${text(source.collected_at)}`;
        if (!records.length && !txt.length) return [];
        const total = Number(norm.total_a), stated = has(norm.total_a), loaded = has(norm.loaded_a) ? Number(norm.loaded_a) : records.filter(r => r.type === 'A').length, partial = source.limited || (stated && total > loaded), size = pick => uniq(addresses.map(a => text(pick(a)))).length;
        const overview = rows([['Domain', domain, true], ['Loaded DNS records', (records.length + txt.length).toLocaleString()], ['Address records in DNSDumpster', stated ? `${total.toLocaleString()}${partial ? `, ${loaded.toLocaleString()} loaded` : ''}` : 'Not stated'], ['Unique IP addresses', size(a => a.ip).toLocaleString()], ['Networks (ASN)', size(a => a.asn) || ''], ['Countries', size(a => a.country || a.country_code) || ''], collected])
            + (partial ? note('The answer is not complete. The plan of the API key limits the number of records, and MANTIS loads one page only. The numbers count only loaded records.') : '') + note(about) + (norm.unread ? note(`${count(norm.unread, 'record')} could not be read.`) : '');
        const of = new Map(addresses.map(a => [text(a.ip), a]));
        const dns = grid(`${id}|dns`, records, { heads: ['Type', 'Host name', 'Value'], many: 'records', text: r => [r.type, r.hostname, r.target, r.priority, ...list(r.ips), ...list(r.ips).map(ip => text(plain(of.get(ip)).ptr))].map(text).join(' '), type: r => text(r.type), typeLabel: 'Types', sort: { type: ['Type', (a, b) => by(r => r.type)(a, b) || by(r => r.hostname)(a, b)], name: ['Host name', by(r => r.hostname)], value: ['Value', by(r => r.target || list(r.ips)[0])] },
            row: r => { const ips = list(r.ips), meta = ips.map(ip => plain(of.get(ip))).filter(a => a.ptr || a.asn_name || a.country), value = [r.target ? linked(r.target) : '', ...ips.slice(0, 6).map(linked)].filter(Boolean).join('<br>');
                return `<tr><td>${esc(text(r.type))}</td><td class="shx-wide vtr-mono">${linked(r.hostname)} ${copyBtn(text(r.hostname), 'host name')}${has(r.priority) ? `<small>Priority ${esc(String(r.priority))}</small>` : ''}</td><td class="shx-wide vtr-mono">${value || O.muted('No address')}${ips.length > 6 ? `<small>and ${ips.length - 6} more</small>` : ''}${meta.length ? more('Details', window.IocVirusTotal.ui.table(['Address', 'Reverse DNS', 'Network', 'Country'], meta.map(a => `<tr><td>${linked(a.ip)}</td><td>${a.ptr ? linked(a.ptr) : O.muted('Not stated')}</td><td>${cell([O.asn(text(a.asn)), text(a.asn_name)].filter(Boolean).join(' '))}</td><td>${M.country(text(a.country)) || cell('')}</td></tr>`).join(''))) : ''}</td></tr>`; } });
        const names = uniq(records.filter(r => /^(A|AAAA|CNAME)$/.test(r.type)).map(r => text(r.hostname).toLowerCase().replace(/\.$/, '')).filter(n => n.endsWith(`.${domain}`))).sort(), item = n => `<li>${linked(n)}</li>`;
        const subdomains = names.length ? `<ul class="lkx-names">${names.slice(0, 24).map(item).join('')}</ul>${names.length > 24 ? more(`Show the other ${names.length - 24}`, `<ul class="lkx-names">${names.slice(24).map(item).join('')}</ul>`) : ''}` : '';
        const texts = txt.length ? `<ul class="dnsd-txt">${txt.map(v => `<li>${v.length > 160 ? more(`${v.slice(0, 120)}...`, `<code>${esc(v)}</code> ${copyBtn(v, 'record')}`) : `<code>${esc(v)}</code> ${copyBtn(v, 'record')}`}</li>`).join('')}</ul>` : '';
        const map = O.loader({ id: `dnsdumpster|map|${domain}`, provider: NAME, url: '/api/dnsdumpster-map', keyName: 'dnsdumpster_key', body: { domain }, label: 'Load Domain Map', cost: '1 request, needs the Plus plan', symbol: 'account_tree', show: a => mapImage(a, domain) });
        return O.wrap([['Overview', 'public', overview], ['DNS Records', 'dns', dns], ['Network & Organization', 'hub', networks(id, addresses)], ['Previously Collected Subdomains', 'lan', subdomains], ['TXT Records', 'description', texts],
            ['Previously Collected Banners & Certificates', 'verified_user', banners(id, bannerRows(addresses.flatMap(a => list(a.banners).map(b => ({ banner: b, ip: text(a.ip), names: list(plain(b).hostnames).length ? b.hostnames.map(text) : list(a.hostnames).map(text) })))))], ['Domain Map', 'account_tree', domain ? map : '']]);
    }
    window.IocDnsDumpster = { sections };
})();

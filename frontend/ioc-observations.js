/**
 * Shared result view of the internet search engines FOFA, ZoomEye and Netlas, and of LeakIX. Also the table with a filter and pages, and the
 * on-demand loader, that Censys, DNSDumpster, Driftnet and Etugen use.
 * Each provider file turns its records, also those of older lookups, into the observations described at `sections`.
 * Everything shown is already loaded. Only Check Access in the settings and the buttons of `loader` send a request, one for each click.
 */
(() => {
    const M = window.MantisUtils, esc = M.escapeHtml;
    const { rows, more, table, copyBtn, list, plain, has, count } = window.IocVirusTotal.ui;
    const FIRST = 25;
    const muted = text => `<span class="vtr-muted">${esc(text)}</span>`;
    const note = html => `<p class="vtr-note">${html}</p>`;
    const html = value => value ? { html: value } : '';
    const pivot = (value, type) => has(value) ? `<a href="#" class="pivot-link" data-indicator="${esc(value)}" data-type="${type}">${esc(value)}</a>` : '';

    // ---- Reading fields ----
    const filled = v => has(v) && !(typeof v === 'object' && !Object.keys(v).length);
    /** A field sent as "geo.country", as nested objects, or as a mix of both. */
    function dig(record, path) {
        if (!record || typeof record !== 'object') return undefined;
        if (filled(record[path])) return record[path];
        const parts = path.split('.');
        for (let i = 1; i < parts.length; i++) {
            const found = dig(plain(record[parts.slice(0, i).join('.')]), parts.slice(i).join('.'));
            if (filled(found)) return found;
        }
        return undefined;
    }
    function flat(value) {
        if (Array.isArray(value)) return [...new Set(value.map(flat).filter(Boolean))].join(', ');
        if (value && typeof value === 'object') return flat(value.name ?? value.en ?? value.names ?? value.value);
        return typeof value === 'string' ? value.trim() : typeof value === 'number' ? String(value) : '';
    }
    /** The first of several names that holds a value, as text. */
    const pick = (record, ...paths) => { for (const path of paths) { const v = flat(dig(record, path)); if (v) return v; } return ''; };
    const asn = value => /^\d+$/.test(value) ? (value === '0' ? '' : `AS${value}`) : value;

    /** A provider time. UTC is written only when the provider states the zone. */
    const time = value => { const m = /^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d)(.*)$/.exec(flat(value)); return m ? `${m[1]} ${m[2]}${/(Z|\+00:?00)$/.test(m[3]) ? ' UTC' : ''}` : flat(value); };
    const day = value => /^\d{4}-\d\d-\d\d/.exec(flat(value))?.[0] || flat(value);
    const collected = data => data.collected_at ? `${time(data.collected_at)}${data.cached ? ', from the memory of MANTIS' : ''}` : 'Not recorded';

    /** The first rows are visible, the others are one click away. */
    const folded = (heads, items, row, many) => !items.length ? '' : `${table(heads, items.slice(0, FIRST).map(row).join(''))}${items.length > FIRST
        ? note(`${FIRST} of ${items.length} loaded ${many} are displayed.`) + more(`Show the other ${items.length - FIRST} ${many}`, table(heads, items.slice(FIRST).map(row).join(''))) : ''}`;
    const group = (items, key) => { const map = new Map(); items.forEach(o => { const k = key(o); if (k) map.set(k, [...(map.get(k) || []), o]); }); return [...map.values()]; };
    const uniq = values => [...new Set(values.filter(has))];
    const some = (values, limit = 8) => values.length > limit ? `${values.slice(0, limit).join(', ')} and ${values.length - limit} more` : values.join(', ');

    const hostKey = o => o.ip || o.name;
    const where = o => `${o.name || o.ip}${o.port ? `:${o.port}` : ''}`;
    const hostCell = o => `<td class="obx-host vtr-mono">${pivot(o.ip, 'ip')}${o.name && o.name !== o.ip ? `<small>${pivot(o.name, 'domain')}</small>` : ''}${hostKey(o) ? '' : esc(o.url)}</td>`;
    const pre = (title, text) => text ? `<h5 class="shx-head">${esc(title)}</h5><pre class="shx-banner">${esc(text)}</pre>` : '';
    const details = (facts, extra = '') => { const body = rows(facts) + extra; return body ? more('Details', body) : ''; };
    const product = o => [o.product, o.version].filter(Boolean).join(' ');

    // ---- Sections ----
    function overview(label, info, items, data) {
        const hosts = uniq(items.map(hostKey)), seen = uniq(items.map(o => o.seen)).sort(), n = items.length;
        const zone = seen.length && !/(Z|\+00:?00)$/.test(seen[0]);
        const total = info.totalKnown ? Number(info.total).toLocaleString() : `Not stated by ${label}`;
        return `${rows([['Query', info.query, true], [`Observations in ${label}`, total], ['Loaded observations', n.toLocaleString()], ['Unique hosts in the loaded observations', hosts.length.toLocaleString()],
            [`Observed by ${label}`, seen.length ? (seen.length > 1 ? `${time(seen[0])} to ${time(seen[seen.length - 1])}` : time(seen[0])) : 'Not stated'], ['Collected by MANTIS', collected(data)]])}
            ${note(`${esc(label)} scans the internet at intervals. These are indexed observations, not the verified current state of a host, and no sign of malicious use.${info.totalKnown && info.total > n ? ` Everything below counts only the ${n} loaded of ${Number(info.total).toLocaleString()} observations.` : ''}${zone ? ` ${esc(label)} does not state the time zone of its observation times.` : ''}`)}
            ${info.malformed ? note(`${count(info.malformed, 'record')} could not be read and ${info.malformed === 1 ? 'is' : 'are'} not shown.`) : ''}`;
    }
    function services(items, compact) {
        const many = uniq(items.map(o => `${o.ip}|${o.name}`)).length > 1;
        const row = o => `<tr>${many ? hostCell(o) : ''}<td class="shx-port">${esc(o.port || 'Not stated')}${o.port && o.transport ? `/${esc(o.transport)}` : ''}</td>
            <td class="shx-wide">${esc(o.service || product(o)) || muted('Not identified')}${o.service && product(o) ? `<small>${esc(product(o))}</small>` : ''}${compact && o.title ? `<small>Title: ${esc(o.title)}</small>` : ''}${compact && o.server ? `<small>Server: ${esc(o.server)}</small>` : ''}
                ${details([['Address', M.safeUrl(o.url) ? html(pivot(o.url, 'url')) : o.url, true], ...(compact ? [['HTTP status', o.status], ['Operating system', o.os], ...o.http] : [])], pre('Banner', o.banner))}</td>
            <td class="shx-time">${esc(time(o.seen)) || muted('Not stated')}</td></tr>`;
        return folded([...(many ? ['Host'] : []), 'Port', 'Service', 'Observed'], [...items].sort((a, b) => a.ip.localeCompare(b.ip) || Number(a.port) - Number(b.port)), row, 'observations');
    }
    function network(items) {
        const place = o => M.place([o.city, o.region], o.country);
        const known = items.filter(o => o.asn || o.org || o.isp || o.network || place(o));
        return folded(['Host', 'Network', 'Organization', 'Location by IP address', 'Ports'], group(known, o => [hostKey(o), o.asn, o.org, o.isp, place(o)].join('|')), found => {
            const o = found[0];
            return `<tr>${hostCell({ ...o, name: o.ip ? '' : o.name })}<td>${pivot(o.asn, 'infra') || muted('Not stated')}${o.asnName ? `<small>${esc(o.asnName)}</small>` : ''}${o.network ? `<small class="vtr-mono">${esc(o.network)}</small>` : ''}</td>
                <td class="shx-wide">${esc(o.org) || muted('Not stated')}${o.isp && o.isp !== o.org ? `<small>Provider: ${esc(o.isp)}</small>` : ''}</td><td>${place(o) || muted('Not stated')}</td><td class="shx-port">${esc(some(uniq(found.map(x => x.port)))) || ''}</td></tr>`;
        }, 'hosts');
    }
    function software(items) {
        const found = items.flatMap(o => [...(o.product ? [{ name: o.product, version: o.version, kind: o.category || 'Product' }] : []), ...(o.os ? [{ name: o.os, kind: 'Operating system' }] : []), ...(o.device ? [{ name: o.device, kind: 'Device' }] : []),
            ...o.software.map(s => ({ name: flat(s.name), version: flat(s.version), kind: flat(s.category) || 'Software' }))].filter(s => s.name).map(s => ({ ...s, at: where(o) })));
        return folded(['Name', 'Version', 'Type', 'Observed on'], group(found, s => `${s.name}|${s.version || ''}|${s.kind}`.toLowerCase()).sort((a, b) => b.length - a.length),
            g => `<tr><td class="shx-wide">${esc(g[0].name)}</td><td>${esc(g[0].version) || muted('Not stated')}</td><td>${esc(g[0].kind)}</td><td class="shx-wide vtr-mono">${esc(some(uniq(g.map(s => s.at)), 4))}</td></tr>`, 'entries');
    }
    function web(items) {
        return folded(['Host', 'Title', 'Server', 'Status'], items.filter(o => o.title || o.server || o.status || o.header || o.http.some(([, v]) => has(v))), o => `<tr><td class="obx-host vtr-mono">${esc(where(o))}</td>
            <td class="shx-wide">${esc(o.title) || muted('No title')}${details([...o.http], pre('Response header', o.header))}</td><td>${esc(o.server) || muted('Not stated')}</td><td>${esc(o.status) || muted('Not stated')}</td></tr>`, 'pages');
    }
    function validity(cert) {
        const from = Date.parse(day(cert.from)), to = Date.parse(day(cert.to)), now = Date.now(), hint = 'By the dates in the certificate, compared with today. This does not check the chain or a revocation.';
        if (to && to < now) return M.badge('high', 'Expired', hint);
        if (from && from > now) return M.badge('medium', 'Not valid yet', hint);
        return to ? M.badge('neutral', 'Within its dates', hint) : muted('Not stated');
    }
    function tls(items) {
        const certs = group(items.filter(o => o.cert.subject || o.cert.sha256 || o.cert.serial), o => o.cert.sha256 || [o.cert.serial, o.cert.issuer, o.cert.subject].join('|'));
        const prints = items.filter(o => o.jarm || o.ja3s || o.tls || o.tlsText);
        const copy = (value, name) => value ? html(`${esc(value)} ${copyBtn(value, name)}`) : '';
        return `${folded(['Subject', 'Issuer', 'Valid', 'Validity', 'Observed on'], certs, g => {
            const c = g[0].cert;
            return `<tr><td class="shx-wide">${esc(c.subject) || muted('No subject')}${details([['Subject details', c.subjectOrg], ['Issuer details', c.issuerOrg], ['SHA-256', copy(c.sha256, 'SHA-256'), true], ['Serial number', copy(c.serial, 'serial number'), true], ['Names', html(c.names.map(n => pivot(n, 'domain')).join(', '))]])}</td>
                <td>${esc(c.issuer || c.issuerOrg) || muted('Not stated')}</td><td class="shx-time">${esc(day(c.from)) || 'Not stated'}<br>to ${esc(day(c.to)) || 'not stated'}</td><td>${validity(c)}</td><td class="vtr-mono">${esc(some(uniq(g.map(where)), 4))}</td></tr>`;
        }, 'certificates')}${prints.length ? `<h5 class="shx-head">TLS fingerprints</h5>${folded(['Host', 'TLS', 'JARM and JA3S'], prints, o => `<tr><td class="obx-host vtr-mono">${esc(where(o))}</td><td>${esc(o.tls) || muted('Not stated')}</td>
            <td class="shx-wide vtr-mono">${[['JARM', o.jarm], ['JA3S', o.ja3s]].filter(([, v]) => v).map(([l, v]) => `${l} ${esc(v)} ${copyBtn(v, l)}`).join('<br>') || muted('None')}${o.tlsText ? more('Certificate text', `<pre class="shx-banner">${esc(o.tlsText)}</pre>`) : ''}</td></tr>`, 'fingerprints')}` : ''}`;
    }
    const other = items => folded(['Host', 'Details'], items.filter(o => o.extra.some(([, v]) => has(v))), o => `<tr><td class="obx-host vtr-mono">${esc(where(o))}</td><td class="shx-wide">${rows(o.extra)}</td></tr>`, 'entries');

    const EMPTY = { ip: '', name: '', url: '', port: '', transport: '', service: '', product: '', version: '', category: '', title: '', server: '', status: '', os: '', device: '', country: '', region: '', city: '', asn: '', asnName: '', org: '', isp: '', network: '', seen: '', jarm: '', ja3s: '', tls: '', banner: '', header: '', tlsText: '' };
    /**
     * Cards of a lookup, or nothing when it holds no record.
     * info: { items, query, total, totalKnown, malformed, unavailable, compact, layout }. compact joins the sections that a provider fills only partly.
     * layout(parts, items) replaces the order of the sections and can add sections of its own.
     * item: the fields of EMPTY, cert { subject, subjectOrg, issuer, issuerOrg, serial, sha256, from, to, names }, software [{ name, version, category }],
     * and http and extra as [label, value] pairs.
     */
    function sections(label, data, info) {
        const items = info.items.map(o => ({ ...EMPTY, http: [], extra: [], software: [], ...o, cert: { subject: '', serial: '', sha256: '', names: [], ...o.cert } })).filter(o => hostKey(o) || o.url);
        if (!items.length && !info.layout) return [];
        const top = overview(label, info, items, data), extra = other(items);
        const missing = info.unavailable?.length ? note(`${esc(label)} did not allow these fields for the API key, so they are unknown and not absent: ${esc(info.unavailable.join(', '))}.`) : '';
        const parts = info.layout ? info.layout({ services: () => services(items, true), network: () => network(items), software: () => software(items), tls: () => tls(items), other: () => extra }, items) : info.compact
            ? [['Overview', 'public', top + network(items)], ['Observed Services', 'lan', services(items, true)], ['Certificates', 'verified_user', tls(items)], ['Additional Metadata', 'description', missing + software(items) + extra]]
            : [['Overview', 'public', top], ['Observed Services', 'lan', services(items)], ['Network & Organization', 'hub', network(items)], ['Software & Technology', 'code', software(items)], ['HTTP Metadata', 'language', web(items)], ['TLS & Certificates', 'verified_user', tls(items)], ['Additional Metadata', 'description', missing + extra]];
        // AI requests leave out everything in an element with data-ai-withheld.
        return parts.filter(([, , body]) => body.trim()).map(([title, ico, body]) => ({ title, icon: ico, html: `<div class="vtr shx obx" data-ai-withheld>${body}</div>` }));
    }

    /** Columns for loaded records, inside cfg.head of a grid. A click sets the filter `key`. entries: [{ value, label, count }] */
    function bars(title, key, entries, chosen, many) {
        if (entries.length < 2) return '';
        const top = Math.max(...entries.map(e => e.count));
        return `<h5 class="shx-head">${esc(title)}</h5><div class="cap-years" role="group" aria-label="${esc(title)}">${entries.map(e => {
            const label = esc(`${e.value}: ${e.count.toLocaleString()} loaded ${many}`);
            return `<button type="button" class="cap-bar" data-obs-set="${esc(`${key}=${e.value}`)}" aria-pressed="${chosen[key] === e.value}" title="${label}" aria-label="${label}"${e.count ? '' : ' disabled'}><b>${e.count || ''}</b><i style="height:${e.count ? Math.max(3, Math.round(e.count / top * 72)) : 0}px"></i><span>${esc(e.label)}</span></button>`;
        }).join('')}</div>`;
    }

    // ---- Addresses from providers ----
    // The same rules as _safe_url in the backend, for lookups that were saved before it existed.
    const SECRET_NAME = /token|secret|passw|pwd|passwd|auth|session|sess(id)?$|^sid$|jwt|signature|^sig$|api.?key|^key$|access.?key|credential|^code$|otp|^pin$|e?mail|phone|^user(name|id)?$|login|^uid$|^state$|nonce|invite|reset|verif|ticket/i;
    const SECRET_VALUE = /[^@\s/]+@[^@\s/]+\.[a-z]{2,}|eyJ[\w-]{8,}|(?=[\w+/=.~-]*\d)(?=[\w+/=.~-]*[a-z])[\w+/=.~-]{24,}/i;
    const SECRET_PATH = /eyJ[\w-]{8,}\.[\w-]+(\.[\w-]+)?|(?<=[/=])[^@/=\s]+@[^@/\s]+\.[a-z]{2,}|(?<=bot)\d{5,}:[\w-]{20,}|(?<=;jsessionid=)[^/?;]+/gi;
    const decoded = value => { try { return decodeURIComponent(value.replace(/\+/g, ' ')); } catch { return value; } };
    /** A web address without logins, fragments, and values that look like tokens, sessions or personal data. */
    function cleanUrl(value) {
        const m = /^(https?|wss?|ftp):\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?/i.exec(flat(value).slice(0, 4000));
        if (!m) return /^[a-z][a-z+-]*:/i.test(flat(value)) ? `${flat(value).split(':')[0].toLowerCase()}: address` : flat(value).replace(/[?#].*/, '').slice(0, 500);
        const pair = piece => { const at = piece.indexOf('='), name = at < 0 ? piece : piece.slice(0, at), content = at < 0 ? '' : piece.slice(at + 1); return content && (SECRET_NAME.test(decoded(name)) || SECRET_VALUE.test(decoded(content))) ? `${name}=REDACTED` : at < 0 && SECRET_VALUE.test(decoded(name)) ? 'REDACTED' : piece; };
        const path = decoded(m[3]).replace(SECRET_PATH, 'REDACTED');
        return `${m[1].toLowerCase()}://${m[2].split('@').pop()}${path === decoded(m[3]) ? m[3] : path}${m[4] ? `?${m[4].split('&').map(pair).join('&')}` : ''}`.slice(0, 2000);
    }

    // ---- Views of a provider ----
    const linked = value => { const v = flat(value).slice(0, 1000); return /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || (/^[\da-f:.]+$/i.test(v) && v.split(':').length > 2) ? pivot(v, 'ip') : /^(\*\.)?([\w-]+\.)+[a-z][\w-]+\.?$/i.test(v) ? pivot(v, 'domain') : esc(v); };
    const cell = value => esc(value) || muted('Not stated');
    const copied = (value, name) => has(value) ? { html: `${esc(value)} ${copyBtn(String(value), name)}` } : '';
    /** Cards from [title, icon, html]. Empty ones are left out. AI requests leave out everything in an element with data-ai-withheld. */
    const wrap = parts => parts.filter(([, , body]) => body && body.trim()).map(([title, symbol, body]) => ({ title, icon: symbol, html: `<div class="vtr shx obx" data-ai-withheld>${body}</div>` }));
    const keep = (map, key, value, limit) => { map.delete(key); map.set(key, value); while (map.size > limit) map.delete(map.keys().next().value); return value; };

    /**
     * A table of loaded records with filters, sorting and pages. A short list is shown without the tools, unless cfg.always is set.
     * cfg: { heads, row(record, toggle) as <tr>, text(record) to search in, sort { key: [label, compare] }, many, always }
     * cfg.type(record) and typeLabel add one selection, cfg.filters [{ key, label, of(record) }] several. `of` can return a list. cfg.sizes replaces the page sizes. cfg.date(record) adds a period, cfg.min { label, of(record) } a lowest number.
     * cfg.detail(record) is shown below its row across the whole table. The row places `toggle`, the button that opens it.
     * An element elsewhere on the page needs data-obs-for with the id of the table.
     * cfg.head(items, chosen) is drawn above the filters. Its elements with data-obs-set="key=value" set a filter.
     */
    const grids = new Map(), holds = (value, one) => Array.isArray(value) ? value.includes(one) : value === one;
    const filtersOf = cfg => cfg.filters || (cfg.type ? [{ key: 'type', label: cfg.typeLabel, of: cfg.type }] : []);
    const option = (value, label, on, html = esc) => `<option value="${esc(value)}"${on ? ' selected' : ''}>${html(label)}</option>`;
    function grid(id, items, cfg) {
        if (!items.length) return '';
        const sizes = cfg.sizes || [25, 50, 100], { chosen = {}, search = '', from = '', to = '', min = '', open = new Set(), sort = Object.keys(cfg.sort || {})[0] || '', size = sizes[0], page = 1 } = grids.get(id) || {};
        const state = keep(grids, id, { id, items, cfg, chosen, search, from, to, min, open, sort, size, page }, 80);
        if (items.length <= 8 && !cfg.always) return table(cfg.heads, (cfg.sort ? [...items].sort(cfg.sort[Object.keys(cfg.sort)[0]][1]) : items).map(r => cfg.row(r, '')).join(''));
        const select = (field, label, options, countries = false) => `<select class="hd-input${countries ? ' country-select' : ''}" data-obs-field="${esc(field)}" aria-label="${esc(label)}">${countries ? M.COUNTRY_SELECT : ''}${options}</select>`;
        const day = (field, label, value) => `<label class="obx-day">${label}<input type="date" class="hd-input" data-obs-field="${field}" value="${esc(value)}"></label>`;
        const filters = filtersOf(cfg).map(f => {
            const values = uniq(items.flatMap(f.of)).sort((a, b) => a.localeCompare(b, undefined, { numeric: true })), now = chosen[f.key] || '', isCountry = /^countr/i.test(f.label);
            return values.length > 1 ? select(`filter:${f.key}`, f.label, option('', `All ${f.label.toLowerCase()}`, !now) + values.map(v => option(v, `${v} (${items.filter(r => holds(f.of(r), v)).length})`, v === now, isCountry ? M.countryOption : esc)).join(''), isCountry) : '';
        }).join('');
        const tools = items.length < 2 ? '' : `<div class="vld-tools"><input type="search" class="hd-input" data-obs-field="search" placeholder="Filter loaded ${esc(cfg.many)}" aria-label="Filter loaded ${esc(cfg.many)}" value="${esc(search)}">${filters}
            ${cfg.min && items.some(r => typeof cfg.min.of(r) === 'number') ? `<label class="obx-day">${esc(cfg.min.label)}<input type="number" step="any" class="hd-input obx-min" data-obs-field="min" value="${esc(min)}"></label>` : ''}${cfg.date ? day('from', 'From', from) + day('to', 'To', to) : ''}${cfg.sort ? select('sort', 'Sort by', Object.entries(cfg.sort).map(([k, [label]]) => option(k, label, k === sort)).join('')) : ''}${items.length > sizes[0] ? select('size', 'Entries on each page', sizes.map(n => option(n, `${n} on each page`, n === size)).join('')) : ''}</div>`;
        return `<div data-obs-grid="${esc(id)}">${cfg.head ? cfg.head(items, chosen) : ''}${tools}<div class="vld-rows">${gridRows(state)}</div></div>`;
    }
    /** The records that the filters leave, sorted. */
    function matching(state) {
        const { items, cfg, chosen } = state, words = state.search.trim().toLowerCase(), filters = filtersOf(cfg).filter(f => chosen[f.key]);
        let found = items.filter(r => filters.every(f => holds(f.of(r), chosen[f.key])) && (!words || cfg.text(r).toLowerCase().includes(words)));
        if (cfg.date && (state.from || state.to)) found = found.filter(r => { const day = cfg.date(r); return day && (!state.from || day >= state.from) && (!state.to || day <= state.to); });
        if (cfg.min && state.min !== '' && Number.isFinite(Number(state.min))) found = found.filter(r => typeof cfg.min.of(r) === 'number' && cfg.min.of(r) >= Number(state.min));
        return cfg.sort ? [...found].sort(cfg.sort[state.sort][1]) : found;
    }
    const narrowed = ({ chosen, search, from, to, min }) => Boolean(search.trim() || from || to || min !== '' || Object.values(chosen).some(Boolean));
    function gridRows(state) {
        const { items, cfg } = state, found = matching(state);
        const pages = Math.max(1, Math.ceil(found.length / state.size)); state.page = Math.min(Math.max(1, state.page), pages);
        const start = (state.page - 1) * state.size, shown = found.slice(start, start + state.size), n = value => value.toLocaleString();
        const step = (by, label, off) => `<button type="button" class="sigma-btn-secondary hd-small" data-obs-page="${by}"${off ? ' disabled' : ''}>${label}</button>`;
        const row = r => {
            const body = cfg.detail?.(r), on = state.open.has(r);
            return cfg.row(r, body ? `<button type="button" class="sgm-icon-btn obx-toggle" data-obs-open="${items.indexOf(r)}" aria-expanded="${on}" aria-label="${on ? 'Hide' : 'Show'} details" title="${on ? 'Hide' : 'Show'} details">${M.icon('keyboard_arrow_down')}</button>` : '')
                + (body && on ? `<tr class="obx-detail"><td colspan="${cfg.heads.length}">${body}</td></tr>` : '');
        };
        return `${shown.length ? table(cfg.heads, shown.map(row).join('')) : note(`No loaded entry matches the filter.`)}<div class="vld-pager"><span role="status">${found.length ? `${n(start + 1)} to ${n(start + shown.length)} of ${n(found.length)}` : '0'} ${found.length === items.length ? `loaded ${esc(cfg.many)}` : `matching ${esc(cfg.many)}, ${n(items.length)} loaded`}</span>
            ${narrowed(state) ? '<button type="button" class="sigma-btn-secondary hd-small" data-obs-clear>Clear Filters</button>' : ''}${pages > 1 ? `<span>${step(-1, 'Previous', state.page < 2)}<span>Page ${state.page} of ${pages}</span>${step(1, 'Next', state.page >= pages)}</span>` : ''}</div>`;
    }
    const gridOf = element => { const other = element.dataset?.obsFor, box = other ? [...document.querySelectorAll('[data-obs-grid]')].find(b => b.dataset.obsGrid === other) : element.closest?.('[data-obs-grid]'); return box && grids.has(box.dataset.obsGrid) ? [box, grids.get(box.dataset.obsGrid)] : []; };
    const redrawGrid = state => document.querySelectorAll('[data-obs-grid]').forEach(box => { if (box.dataset.obsGrid === state.id) box.outerHTML = grid(state.id, state.items, state.cfg); });
    /** Replaces the records of a table that is on the page. Filters, sorting and opened details stay. */
    function extend(id, items) {
        const state = grids.get(id);
        if (state && items.length > state.items.length) { state.items = items; redrawGrid(state); }
    }
    document.addEventListener('input', event => {
        const field = event.target.dataset?.obsField, [box, state] = field ? gridOf(event.target) : [], value = event.target.value;
        if (!state) return;
        if (field.startsWith('filter:')) state.chosen[field.slice(7)] = value; else state[field] = field === 'size' ? Number(value) : value;
        state.page = 1;
        if (field.startsWith('filter:') && state.cfg.head) return redrawGrid(state);
        box.querySelector('.vld-rows').innerHTML = gridRows(state);
    });
    document.addEventListener('click', event => {
        const target = event.target.closest?.('[data-obs-page], [data-obs-open], [data-obs-set], [data-obs-clear]'), [box, state] = target ? gridOf(target) : [];
        if (!state) return;
        const { obsPage, obsOpen, obsSet } = target.dataset;
        if ('obsClear' in target.dataset) { Object.assign(state, { chosen: {}, search: '', from: '', to: '', min: '', page: 1 }); redrawGrid(state); gridOf(target)[0]?.querySelector('[data-obs-field]')?.focus(); return; }
        if (obsSet) { const at = obsSet.indexOf('='), key = obsSet.slice(0, at), value = obsSet.slice(at + 1); state.chosen[key] = state.chosen[key] === value && !target.dataset.obsFor ? '' : value; state.page = 1; redrawGrid(state); if (target.dataset.obsFor) gridOf(target)[0]?.scrollIntoView({ block: 'start', behavior: 'smooth' }); return; }
        if (obsOpen) { const record = state.items[Number(obsOpen)]; if (!state.open.delete(record)) state.open.add(record); } else state.page += Number(obsPage);
        box.querySelector('.vld-rows').innerHTML = gridRows(state);
    });

    /** A button that sends one request when an analyst clicks it, and then its answer. job: { id, url, keyName, body, label, cost, symbol, provider, show(answer) } */
    const jobs = new Map(), answers = new Map(), running = new Set();
    /** The answer that a button already loaded. */
    const loaded = id => { const answer = answers.get(id); return answer && !answer.error ? answer : null; };
    function loader(job) {
        keep(jobs, job.id, job, 400);
        const known = answers.get(job.id), busy = running.has(job.id), failed = !!known?.error;
        return `<div class="vld-slot" data-obs-slot="${esc(job.id)}">${!known ? '' : failed ? window.IocSilentPush.errors([known], job.provider) : job.show(known)}${!known || failed ? `<div class="ghx-actions"><button type="button" class="sigma-btn-secondary hd-small" data-obs-load${busy ? ' disabled' : ''}>${busy ? '' : `${M.icon(job.symbol || 'download')} `}${esc(failed ? 'Try Again' : job.label)}</button><span class="vtr-muted" role="status">${busy ? 'Loading...' : esc(job.cost)}</span></div>` : ''}</div>`;
    }
    document.addEventListener('click', async event => {
        const id = event.target.closest?.('[data-obs-load]')?.closest('[data-obs-slot]')?.dataset.obsSlot, job = jobs.get(id);
        if (!job || running.has(id)) return;
        const redraw = () => document.querySelectorAll('[data-obs-slot]').forEach(box => { if (box.dataset.obsSlot === id) box.outerHTML = loader(job); });
        running.add(id); answers.delete(id); redraw();
        let answer;
        try {
            const response = await fetch(`${API_BASE}${job.url}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...job.body, ...(job.keyName ? { [job.keyName]: localStorage.getItem(`ioc_${job.keyName}`) || '' } : {}) }) });
            answer = await response.json();
            if (!response.ok) answer = { error: `${job.provider} records could not be loaded. ${typeof answer.detail === 'string' ? answer.detail : ''}`.trim() };
        } catch { answer = { error: `${job.provider} records could not be loaded, because MANTIS did not answer.` }; }
        running.delete(id); keep(answers, id, answer, 40); redraw();
    });

    // ---- Settings ----
    const number = v => typeof v === 'number' ? v.toLocaleString() : 'Not stated';
    const quota = (left, limit) => left === -1 ? 'Unlimited' : typeof left !== 'number' ? 'Not stated' : `${number(left)} left${limit > 0 ? `, limit ${number(limit)}` : ''}`;
    const ACCESS = {
        fofa: { label: 'FOFA', facts: s => [['Membership', s.member === true ? 'Active' : s.member === false ? 'None' : 'Not stated'], ['Level number', has(s.vip_level) ? s.vip_level : 'Not stated'], ['Expires', s.expires || 'Not stated'], ['API queries', quota(s.remain_api_query)], ['API records', quota(s.remain_api_data)],
                ['F points', number(s.fofa_point)], ['Free F points', quota(s.remain_free_point)], ['F coins', number(s.fcoin)]],
            hint: 'FOFA does not explain the level numbers and does not state whether a check costs quota.' },
        zoomeye: { label: 'ZoomEye', facts: s => [['Plan', s.plan || 'Not stated'], ['Expires', s.expires || 'Not stated'], ['Basic Points', number(s.points)], ['ZoomEye Points', number(s.zoomeye_points)]],
            hint: 'ZoomEye counts one point for each returned result. It does not state whether a check costs points.' },
        netlas: { label: 'Netlas', facts: s => [['Plan', s.plan || 'Not stated'], ['Expires', s.expires || 'Not stated'], ['Requests', quota(s.requests_left, s.requests_limit)], ['Requests reset', s.requests_reset || 'Not stated'], ['Search Coins', quota(s.coins_left, s.coins_limit)], ['Search Coins reset', s.coins_reset || 'Not stated']],
            hint: 'A search costs one request and one Search Coin for each returned record. Netlas states that reading the profile costs nothing. It does not state this for the counters.' },
        censys: { label: 'Censys', facts: s => [['Balance of', s.scope === 'organization' ? 'The organization' : 'The user account'], ['Credits', typeof s.balance === 'number' ? s.balance.toLocaleString() : 'Not available'], ['Credits reset', time(s.resets_at) || 'Not stated'], ['Next credits expire', time(s.next_expiry) || 'Not stated']],
            hint: 'Loading a host or certificate costs one credit, and one page of a search costs one credit. Censys does not state whether this check costs credits.' },
        driftnet: { label: 'Driftnet', facts: s => [['Plan', s.plan || 'Not available'], ['Used', typeof s.usage === 'number' ? number(s.usage) : 'Not available'], ['Limit', typeof s.limit === 'number' ? number(s.limit) : 'Not available'], ['Remaining', typeof s.remaining === 'number' ? number(s.remaining) : 'Not available'], ['Next reset', time(s.next_reset) || 'Not available'],
                ...(typeof s.priority_limit === 'number' ? [['Priority scans', `${typeof s.priority_usage === 'number' ? number(s.priority_usage) : 'Unknown'} used of ${number(s.priority_limit)}. MANTIS never uses this quota.`]] : [])],
            hint: 'Driftnet does not state whether this check counts as a request.' },
        urlscan: { label: 'URLScan.io', facts: s => (s.limits || []).map(l => [`${{ search: 'Searches', retrieve: 'Scan details', public: 'Public submissions', unlisted: 'Unlisted submissions', private: 'Private submissions' }[l.action] || l.action} each ${l.window}`,
                `${typeof l.remaining === 'number' ? `${number(l.remaining)} left` : 'Remaining not stated'}, limit ${number(l.limit)}${l.reset ? `, reset ${time(l.reset)}` : ''}${['public', 'unlisted', 'private'].includes(l.action) ? '. MANTIS never submits a scan.' : ''}`]),
            hint: 'URLScan.io does not state whether this check counts as a request.' },
        validin: { label: 'Validin', facts: s => [['Queries left today', quota(s.daily)], ['Daily reset', time(s.daily_reset) || 'Not stated'], ['Queries left this month', quota(s.monthly)], ['Monthly reset', time(s.monthly_reset) || 'Not stated']],
            hint: 'Validin does not state here which plan you have, and not whether this check counts as a query. A lookup costs two queries.' },
        threatcluster: { label: 'ThreatCluster', check: '/api/threatcluster/status', facts: s => [['Plan', s.tier || 'Not stated'], ['Permission for lookups', s.has_ioc_scope === true ? 'iocs:read is granted' : s.has_ioc_scope === false ? 'iocs:read is missing, so lookups will fail' : 'Not stated'], ['All permissions', (s.scopes || []).join(', ')], ['Credits', quota(s.remaining_today, s.daily_limit)], ['Used today', number(s.used_today)], ['Credits reset', time(s.resets_at) || 'Not stated'],
                ...(s.pack_balance ? [['Prepaid credits', number(s.pack_balance)]] : []), ['Request limit', s.rate_limit || 'Not stated']],
            note: 'The numbers are from the last check and are kept until MANTIS restarts. The check costs no credits. A lookup costs one credit, and by the documentation none when nothing is found.' }
    };
    function accessHtml(provider, state) {
        const { label, facts, hint, note: own } = ACCESS[provider];
        return `<div class="vtr">${state.checked_at ? rows([['API key', state.error ? 'See the message below' : 'Accepted'], ...facts(state), ['Last successful check', time(state.checked_at)]]) : ''}
            ${[state.error, state.counters_error].filter(Boolean).map(e => `<p class="vtr-note" role="alert">${esc(e)}</p>`).join('')}${note(own || `The numbers are from the last check and are kept until MANTIS restarts. ${esc(label)} does not state here which fields the key may read. ${hint}`)}</div>`;
    }
    const access = async (provider, method) => {
        const key = localStorage.getItem(`ioc_${provider}_key`) || '', check = method === 'POST' && ACCESS[provider].check;
        const response = check ? await fetch(`${API_BASE}${check}`, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ api_key: key }) }) : await fetch(`${API_BASE}/api/provider-access/${provider}`, { method, headers: { 'X-Provider-Key': key } });
        const data = await response.json();
        return response.ok ? data : { ...(check ? data : {}), error: typeof data.detail === 'string' ? data.detail : 'The check failed.' };
    };
    document.addEventListener('click', async event => {
        const button = event.target.closest?.('[data-access]'), provider = button?.dataset.access;
        if (!button) return;
        const box = document.getElementById(`${provider}-access`);
        button.disabled = true;
        box.innerHTML = '<p class="vtr-note" role="status">Checking access...</p>';
        try { box.innerHTML = accessHtml(provider, await access(provider, 'POST')); } catch { box.innerHTML = accessHtml(provider, { error: 'MANTIS could not be reached.' }); }
        button.disabled = false;
    });
    /** Shows the last check when the settings open. This sends no request to a provider. */
    document.addEventListener('DOMContentLoaded', () => Object.keys(ACCESS).forEach(provider => {
        const box = document.getElementById(`${provider}-access`);
        if (box) new IntersectionObserver((entries, observer) => {
            if (!entries.some(e => e.isIntersecting)) return;
            observer.disconnect();
            access(provider, 'GET').then(state => { if (state.checked_at && !box.innerHTML) box.innerHTML = accessHtml(provider, state); }).catch(() => {});
        }).observe(box.parentElement);
    }));
    window.IocObservations = { sections, accessHtml, dig, flat, pick, asn, time, collected, folded, note, muted, pivot, uniq, some, linked, cell, copied, wrap, grid, bars,
        /** What the filters of a table leave, for an export: { items, filters }. */
        matching: id => { const state = grids.get(id); return state ? { items: matching(state), filters: Object.fromEntries([...Object.entries(state.chosen), ['search', state.search.trim()]].filter(([, value]) => value)) } : null; },
        extend, loader, loaded, cleanUrl };
})();

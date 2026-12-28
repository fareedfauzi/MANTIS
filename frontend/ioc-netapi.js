/**
 * NetAPI results: honeypot and compromised-domain lists, and newly registered domains. Shared parts are in ioc-observations.js.
 * The details of an account lookup are loaded only by a click, one request each. They stay on the page and are not saved.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, table, list, plain, has, count } = window.IocVirusTotal.ui;
    const { cell, note, muted, time, grid, uniq, wrap, pivot, folded } = O, text = (v, limit = 300) => O.flat(v).replace(/\s+/g, ' ').slice(0, limit), day = v => /^\d{4}-\d\d-\d\d/.exec(text(v))?.[0] || '';
    const asn = v => /^(AS)?[1-9]\d*$/i.test(text(v)) ? `AS${text(v).replace(/^AS/i, '')}` : '', html = value => value ? { html: value } : '';
    const credit = '<a class="tgm-link" href="https://netapi.com/compromised-ips/" target="_blank" rel="noopener noreferrer">NetAPI Nightwatch</a>, licensed under <a class="tgm-link" href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener noreferrer">CC BY 4.0</a>';
    const kindOf = d => d.matched_domain !== undefined || d.enrichment || d.indicator_type === 'domain' ? 'domain' : d.matched_ip !== undefined || d.reverse_ip || d.indicator_type === 'ip' ? 'ip' : 'domain';
    const STATE = { current: 'Current', stale: 'Out of date', never: 'Not collected yet' };
    function overview(d, kind) {
        const listed = d.listed_now || d.listed_ever, value = text(d.extracted_host || d.value, 260);
        return rows([[listed ? kind === 'ip' ? 'Listed IP' : 'Listed domain' : kind === 'ip' ? 'Queried IP' : 'Queried domain', listed ? text(kind === 'ip' ? d.matched_ip || value : d.matched_domain || value) : value, true],
            ['Listing', d.listed_now ? kind === 'ip' ? 'Listed, seen in the last 48 hours' : 'Listed now' : d.listed_ever ? kind === 'ip' ? 'Listed before, seen in the last 30 days' : 'Listed before, not now' : 'Not listed'],
            ['First seen', time(d.first_seen)], ['Last seen', time(d.last_seen)], ['Honeypot sensors', d.sensors || ''], ['Main attack type', text(d.primary_attack_type)], ['Live check', d.live_check_ok === false ? 'Failed' : d.live_check_ok ? 'Answered' : ''], ['Collected by MANTIS', d.collected_at ? O.collected(d) : 'Not recorded']])
            + (d.parent_domain_match ? note(`The list holds the parent domain ${esc(text(d.matched_domain))}, not ${esc(value)} itself.`) : '')
            + (d.scope_disclaimer ? note(`NetAPI knows hosts, so only ${esc(value)} was checked and not the full URL.`) : '')
            + (d.live_check_ok === false && listed ? note(`The live check failed, so this comes from the local copy of the lists. ${esc(text(d.live_check_error))}`) : '');
    }
    function activity(d) {
        const cve = c => `<button type="button" class="sigma-btn-secondary hd-small netapi-nav-cve" data-cve="${esc(c)}">${esc(c)}</button>`, tech = t => `<a class="tgm-link" href="https://attack.mitre.org/techniques/${esc(t.replace('.', '/'))}/" target="_blank" rel="noopener noreferrer">${esc(t)}</a>`;
        const cves = list(d.cves).map(c => text(c)).filter(c => /^CVE-\d{4}-\d{4,}$/i.test(c)), mitre = list(d.mitre).map(c => text(c)).filter(c => /^T\d{4}(\.\d{3})?$/.test(c)), reason = uniq([text(d.block_reason), text(d.evidence)]);
        return !d.listed_now && !d.listed_ever ? '' : rows([['Category', text(d.category_label || d.category)], ['Families', uniq(list(d.malware_families).map(v => text(v)).filter(v => v && v !== 'unknown')).join(', ')], ['Vulnerabilities', html(cves.map(cve).join(' '))], ['ATT&CK techniques', html(mitre.map(tech).join(', '))], ['Evidence', reason.join('. ')]])
            + note('A honeypot saw attacks from this address. This is no proof of command and control, and the address can belong to a victim or a shared network.');
    }
    const threat = t => { const x = plain(t); return { name: text(x.name || x.type) || 'Not named', type: text(x.type), family: text(x.family), cve: uniq([...list(x.cves), x.cve].map(v => text(v)).filter(Boolean)).join(', '), first: text(x.first), last: text(x.last) }; };
    function attacks(id, d) {
        const items = list(d.attack_classifications).map(threat);
        return !items.length ? '' : grid(`${id}|attacks`, items, { heads: ['Attack', 'Family', 'Vulnerability', 'First seen', 'Last seen'], many: 'attack types', sizes: [10, 25, 50], text: t => Object.values(t).join(' '), filters: [{ key: 'family', label: 'Families', of: t => t.family || 'Not stated' }],
            sort: { newest: ['Last seen first', (a, b) => b.last.localeCompare(a.last)], name: ['Name', (a, b) => a.name.localeCompare(b.name)] }, row: t => `<tr><td class="shx-wide">${esc(t.name)}</td><td>${cell(t.family)}</td><td class="vtr-mono">${cell(t.cve)}</td><td class="shx-time">${cell(time(t.first))}</td><td class="shx-time">${cell(time(t.last))}</td></tr>` });
    }
    function timeline(d) {
        const items = list(d.attack_classifications).map(threat).filter(t => day(t.first) && day(t.last)), stamps = items.flatMap(t => [Date.parse(day(t.first)), Date.parse(day(t.last))]), from = Math.min(...stamps), span = Math.max(...stamps) - from;
        if (items.length < 2 || !span) return '';
        const pct = v => (Date.parse(day(v)) - from) / span * 100;
        return folded(['Attack', 'Period', 'Days'], items.sort((a, b) => a.first.localeCompare(b.first)), t => { const left = Math.min(98, pct(t.first)), width = Math.max(2, pct(t.last) - pct(t.first)); return `<tr><td class="shx-wide">${esc(t.name)}</td><td class="net-span"><span class="net-track"><i style="left:${left.toFixed(1)}%;width:${Math.min(width, 100 - left).toFixed(1)}%"></i></span></td><td class="shx-time">${day(t.first) === day(t.last) ? esc(day(t.first)) : `${esc(day(t.first))} to ${esc(day(t.last))}`}</td></tr>`; }, 'periods')
            + note('Each bar runs from the first to the last sighting. NetAPI does not say what happened in between.');
    }
    const network = d => { const as = asn(d.asn); return rows([['Country', text(d.country)], ['Network', html([pivot(as, 'infra'), esc(text(d.as_name))].filter(Boolean).join(' '))]]); };
    function domainContext(d) {
        const label = text(d.classification_label), registrar = typeof d.registrar === 'object' ? text(plain(d.registrar).brand_name || plain(d.registrar).name) : text(d.registrar);
        return rows([['Classification', d.listed_now || d.listed_ever ? label : ''], ['Type at NetAPI', text(d.threat_type)], ['Evidence', uniq([text(d.evidence), text(d.block_reason)]).join('. ')], ['Registrar', registrar], ['Rank by popularity', d.top1m_rank ? `${Number(d.top1m_rank).toLocaleString()} of the top million` : '']]) + (d.classification_description ? note(esc(text(d.classification_description))) : '') + (d.top1m_rank ? note('A popular domain can still be abused.') : '');
    }
    function coverage(d) {
        const feed = plain(d.feed), names = [['active', kindOf(d) === 'ip' ? 'Last 48 hours' : 'Listed now'], ['historical', kindOf(d) === 'ip' ? 'Last 30 days' : 'Listed before']].filter(([k]) => feed[k]);
        if (names.length && names.every(([k]) => feed[k].state === 'never')) return note(`The local NetAPI lists are not collected yet. Synchronize them in Data Feeds. Source: ${credit}.`);
        return (names.length ? table(['Local list', 'State', 'Last synchronized', 'State of the list', 'Records'], names.map(([k, name]) => { const f = plain(feed[k]); return `<tr><td>${name}</td><td>${esc(STATE[f.state] || 'Not stated')}${f.partial ? '<small>Incomplete download</small>' : ''}${f.last_attempt_failed ? '<small>The last attempt failed</small>' : ''}</td><td class="shx-time">${cell(time(f.last_synced))}</td><td class="shx-time">${cell(time(f.feed_updated_at))}</td><td>${Number(f.records || 0).toLocaleString()}</td></tr>`; }).join('')) : note('The saved lookup does not say how current the local lists were.'))
            + note(`Source: ${credit}.`);
    }
    // ---- Account lookups, one request for each click ----
    function domainDetails(a) {
        const servers = list(a.nameservers).map(v => text(v)).filter(Boolean), registrar = typeof a.registrar === 'object' ? text(plain(a.registrar).brand_name || plain(a.registrar).name) : text(a.registrar);
        return a.found === false || a.available === false ? note('NetAPI has no details of this domain.') : rows([['Address', html(pivot(text(a.ip || a.hosting_ip), 'ip'))], ['Host name', text(a.hostname)], ['Country', text(a.ip_country || a.hosting_country)], ['Network', html([pivot(asn(a.asn), 'infra'), esc(text(a.as_name))].filter(Boolean).join(' '))], ['DNS provider', text(plain(a.dns_provider).name)], ['Name servers', servers.join(', ')], ['Registrar', registrar], ['Registered', time(a.registered_on)], ['Expires', time(a.expires_on)], ['Registration checked', time(a.whois_checked_on)], ['Last seen', time(a.last_seen)], ['Domains at the same address', has(a.co_hosted_domain_count) ? Number(a.co_hosted_domain_count).toLocaleString() : '']]);
    }
    function hosted(a, id) {
        const names = uniq(list(a.domains).map(v => text(v, 253))), total = Number(a.total) || names.length;
        return !names.length ? note('NetAPI knows no domain at this address.') : grid(`${id}|hosted`, names, { heads: ['Domain'], many: 'domains', text: n => n, sort: { az: ['Name', (a, b) => a.localeCompare(b)] }, row: n => `<tr><td class="shx-wide vtr-mono">${pivot(n, 'domain')}</td></tr>` })
            + note(`${total > names.length ? `NetAPI knows ${total.toLocaleString()} domains, and the first ${names.length} were loaded. ` : ''}Domains at one address often belong to different owners.`);
    }
    function enrichment(d, kind, id) {
        const old = plain(kind === 'ip' ? d.reverse_ip : d.enrichment), value = text(d.extracted_host || d.value, 253), terms = note('Account lookups are not under CC BY 4.0. MANTIS does not save them with the lookup, and leaves them out of AI requests and exports.');
        if (old.available) return (kind === 'ip' ? hosted(old, id) : domainDetails(old)) + terms;
        if (!value) return '';
        return O.loader({ id: `netapi|${kind}|${value}`, provider: 'NetAPI', url: '/api/netapi/lazy', keyName: 'netapi_key', body: { kind: kind === 'ip' ? 'lookup-ip' : 'lookup-domain', value }, label: kind === 'ip' ? 'Load Domains at This Address' : 'Load Domain Details', cost: '1 request of your daily limit, needs a token', symbol: 'cloud_download', show: a => kind === 'ip' ? hosted(a, id) : domainDetails(a) }) + terms;
    }
    function leads(d) {
        const items = list(d.results).map(plain).map(r => ({ domain: text(r.domain, 253), tld: text(r.tld), added: text(r.added_on) })).filter(r => r.domain);
        return !items.length ? [] : wrap([['Overview', 'travel_explore', rows([['Keyword', text(d.query)], ['Loaded domains', items.length.toLocaleString()], ['Period', d.days ? `Last ${d.days} days` : ''], ['Collected by MANTIS', d.collected_at ? O.collected(d) : 'Not recorded']]) + (d.truncated ? note('NetAPI has more matching domains than it sent.') : '') + note('The names of these new domains hold the keyword. This is no sign of phishing.')],
            ['Newly Registered Domains', 'language', grid(`netapi|new|${text(d.query)}|${text(d.collected_at)}`, items, { heads: ['Domain', 'Added'], many: 'domains', text: r => r.domain, filters: [{ key: 'tld', label: 'Top-level domains', of: r => r.tld || 'Not stated' }], sort: { newest: ['Newest first', (a, b) => b.added.localeCompare(a.added)], az: ['Name', (a, b) => a.domain.localeCompare(b.domain)] }, row: r => `<tr><td class="shx-wide vtr-mono">${pivot(r.domain, 'domain')}</td><td class="shx-time">${cell(time(r.added))}</td></tr>` })],
            ['Source Attribution', 'info', note(`Source: ${credit}.`)]]);
    }
    function sections(source) {
        const d = plain(source);
        if (Array.isArray(d.results)) return leads(d);
        if (!d.listed_now && !d.listed_ever) return d.error ? wrap([['Provider Access & Errors', 'warning', window.IocSilentPush.errors([d], 'NetAPI')]]) : [];
        const kind = kindOf(d), id = `netapi|${text(d.value)}|${text(d.collected_at)}`;
        return wrap([['Overview', 'radar', overview(d, kind)], ['Honeypot Attack Activity', 'bug_report', kind === 'ip' ? activity(d) : ''], ['Observed Attack Classifications', 'category', attacks(id, d)], ['Activity Timeline', 'timeline', timeline(d)], ['Network & Geographic Context', 'public', kind === 'ip' ? network(d) : ''], ['Domain & URL Context', 'language', kind === 'domain' ? domainContext(d) : ''],
            [kind === 'ip' ? 'Domains at This Address' : 'Domain Details', 'dns', enrichment(d, kind, id)], ['Observation Coverage & Feed Freshness', 'schedule', coverage(d)]]);
    }
    /** Below the message that nothing is listed, or that the check failed. */
    function stateExtra(source) {
        const d = plain(source);
        if (Array.isArray(d.results) || !d.feed) return '';
        const kind = kindOf(d), id = `netapi|${text(d.value)}|${text(d.collected_at)}`, part = (title, body) => body && body.trim() ? `<h5 class="shx-head">${title}</h5>${body}` : '';
        return `<div class="vtr shx obx" data-ai-withheld>${d.error ? '' : part('Overview', overview(d, kind))}${part('Domain context', kind === 'domain' && d.top1m_rank ? domainContext(d) : '')}${part('Feed freshness', coverage(d))}${part(kind === 'ip' ? 'Domains at this address' : 'Domain details', enrichment(d, kind, id))}</div>`;
    }
    const accessHtml = s => `<div class="vtr">${s.authenticated ? rows([['Token', 'Accepted'], ['Plan', text(plain(s.plan).name || s.tier)], ['Lookups', has(plain(plain(s.limits).lookup).per_day) ? `${Number(s.limits.lookup.per_day).toLocaleString()} a day` : 'Not stated'], ['Checked', s.checked_at ? time(s.checked_at) : '']]) : s.ok ? note('No token is set. The public lists, the live check and the search for new domains work without one.') : `<p class="vtr-note" role="alert">${esc(text(s.error) || 'The check failed.')}</p>`}${s.authenticated ? note('This is the limit of the plan. NetAPI does not say how many lookups are left.') : ''}</div>`;
    window.IocNetApi = { sections, stateExtra, accessHtml };
})();

/**
 * URLScan.io results: existing scans that others made, as one table. Shared parts are in ioc-observations.js.
 * MANTIS never visits or submits an address. Only the buttons for scan details and for more scans send a request, one for each click. Screenshots are not loaded.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, more, table, external, list, plain, has, count } = window.IocVirusTotal.ui;
    const { linked, cell, copied, note, muted, time, grid, uniq, cleanUrl, pivot, wrap, loader, loaded, extend, some } = O, text = v => O.flat(v).slice(0, 2000), NAME = 'URLScan.io';
    const MATCH = { primary: 'Page itself', task: 'Submitted address', subdomain: 'Subdomain page', contacted: 'Contacted by another site', downloaded_file: 'Downloaded file', http_response: 'HTTP response', match: 'Matches the search', restricted: 'Not public' };
    const RANK = Object.keys(MATCH), VERDICT = { flagged: ['high', 'Flagged'], unflagged: ['neutral', 'Not flagged'], none: ['neutral', 'No verdict'], unknown: ['neutral', 'Not stated'] };
    const VISIBLE = { public: 'Public', unlisted: 'Unlisted', private: 'Private', unknown: 'Unknown' }, UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
    const verdict = s => { const [level, label] = VERDICT[s.verdict] || VERDICT.unknown; return M.badge(level, label, s.verdict === 'flagged' ? 'URLScan.io marked this scan as malicious. MANTIS did not check it.' : 'This is no sign that the page is safe.'); };

    /** A scan with cleaned addresses. A scan that is not known to be public keeps only its time, visibility and verdict, also in older lookups. */
    function read(row) {
        const s = plain(row), visibility = ['public', 'unlisted', 'private'].includes(text(s.task_visibility).toLowerCase()) ? text(s.task_visibility).toLowerCase() : 'unknown';
        const base = { time: text(s.time), visibility, verdict: s.verdict in VERDICT ? s.verdict : s.malicious === true ? 'flagged' : s.malicious === false ? 'unflagged' : 'unknown', status: text(s.page_status), match: MATCH[s.match_kind] ? s.match_kind : 'match' };
        if (visibility !== 'public') return { ...base, match: 'restricted', restricted: true };
        const uuid = UUID.test(text(s.uuid)) ? text(s.uuid) : '', file = plain(s.file);
        return { ...s, ...base, uuid, submitted: cleanUrl(s.task_url), final: cleanUrl(s.page_url), report: uuid ? `https://urlscan.io/result/${uuid}/` : '', shot: uuid && (s.has_screenshot || s.screenshot_url) ? `https://urlscan.io/screenshots/${uuid}.png` : '', file: file.url || file.filename ? { ...file, url: cleanUrl(file.url) } : null };
    }
    function scansOf(data) {
        const n = plain(data.normalized);
        let found = list(n.scans);
        if (list(n.file_matches).length || list(n.response_matches).length) {  // hash lookups of older versions
            const byId = new Map(found.map(s => [s.uuid, s]));
            found = [...n.file_matches || []].map(f => ({ ...plain(byId.get(f.scan_uuid)), match_kind: 'downloaded_file', file: f })).concat(list(n.response_matches).map(s => ({ ...s, match_kind: 'http_response' })));
        } else if (!found.length) found = list(data.results).map(r => { const t = plain(plain(r).task), p = plain(plain(r).page); return { uuid: t.uuid || r._id, time: t.time, task_url: t.url, task_domain: t.domain, task_visibility: t.visibility, page_url: p.url, page_domain: p.domain, page_ip: p.ip, page_asn: p.asn, page_asnname: p.asnname, page_country: p.country, page_server: p.server, page_status: p.status, page_title: p.title }; });
        return unique(found.map(read));
    }
    const unique = scans => [...new Map(scans.map(s => [s.restricted ? JSON.stringify([s.time, s.visibility, s.status]) : `${s.uuid || [s.submitted, s.time].join('|')}|${s.match === 'downloaded_file' || s.match === 'http_response' ? s.match : ''}`, s])).values()];

    // ---- Details of one scan ----
    const names = (title, items, total, type) => !items.length ? '' : more(title, `<div class="vtr-mono usc-list">${items.map(v => `<div>${type === 'url' ? esc(cleanUrl(v)) : linked(v)}</div>`).join('')}</div>${total > items.length ? note(`${items.length} of ${Number(total).toLocaleString()} are loaded.`) : ''}`, Number(total || items.length).toLocaleString());
    function details(answer) {
        const n = plain(answer.normalized), judged = plain(n.verdicts), c = plain(n.contacted), totals = plain(n.contacted_totals), k = plain(n.counts), head = title => `<h5 class="shx-head">${title}</h5>`;
        const sources = list(judged.sources).map(plain), label = { overall: 'Overall', urlscan: 'URLScan.io', engines: 'Engines', community: 'Community' };
        const verdicts = head('Verdicts of URLScan.io') + (sources.length ? table(['Source', 'Verdict', 'Score', 'Categories, brands and tags'], sources.map(v => `<tr><td>${esc(label[v.name] || text(v.name))}</td><td>${verdict({ verdict: v.state })}</td><td>${has(v.score) ? esc(v.score) : muted('Not stated')}</td><td class="shx-wide">${cell([...list(v.categories), ...list(v.brands), ...list(v.tags)].map(text).join(', '))}</td></tr>`).join(''))
            + note('Scores run from -100 to 100. Not flagged and no verdict do not mean that a page is safe.' + (sources.some(v => v.name === 'engines') ? ' URLScan.io no longer uses the verdict of engines and advises not to rely on it.' : '')) : note('The scan holds no verdict. This does not mean that the page is safe.'));
        const certificates = list(n.certificates).map(plain), technologies = list(n.technologies).map(plain), files = list(n.files).map(plain), protocols = list(n.protocols).map(plain);
        const page = rows([['Requests in the scan', k.requests?.toLocaleString()], ['Encrypted requests', has(k.secure_percentage) ? `${k.secure_percentage}%` : ''], ['Requests flagged by URLScan.io', has(k.flagged_requests) ? String(k.flagged_requests) : ''], ['Protocols', protocols.map(p => `${text(p.name)}${has(p.count) ? ` (${p.count})` : ''}`).join(', ')], ['Servers', some(list(n.servers).map(text), 8)], ['Networks contacted', some(list(n.networks).map(v => O.asn(text(v))), 10)], ['Cisco Umbrella rank', has(n.umbrella_rank) ? Number(n.umbrella_rank).toLocaleString() : ''], ['Countries contacted', list(n.countries).map(text).join(', ')]]);
        const brands = list(n.brands_named).map(plain), named = brands.length ? head('Brands named by URLScan.io') + O.folded(['Brand', 'Sectors', 'Countries'], brands, b => `<tr><td>${esc(text(b.name))}</td><td class="shx-wide">${cell(list(b.sectors).map(text).join(', '))}</td><td>${M.countries(list(b.countries).map(text)) || cell('')}</td></tr>`, 'brands') + note('URLScan.io compares a page with known brands. A named brand can be its real site, a copy or a mention.') : '';
        return `${verdicts}${named}${page ? head('Page traffic') + page : ''}
            ${certificates.length ? head('TLS certificates in the scan') + O.folded(['Subject', 'Issuer', 'Valid'], certificates, x => `<tr><td class="shx-wide">${cell(text(x.subject))}</td><td>${cell(text(x.issuer))}</td><td class="shx-time">${esc(time(x.valid_from)) || 'Not stated'}<br>to ${esc(time(x.valid_to)) || 'not stated'}</td></tr>`, 'certificates') : ''}
            ${technologies.length ? head('Technologies') + O.folded(['Name', 'Categories', 'Confidence of URLScan.io'], technologies, t => `<tr><td>${esc(text(t.name))}</td><td class="shx-wide">${cell(list(t.categories).map(text).join(', '))}</td><td>${has(t.confidence) ? `${esc(t.confidence)}%` : muted('Not stated')}</td></tr>`, 'technologies') : ''}
            ${files.length ? head('Files that the page downloaded') + O.folded(['Name', 'Type', 'Size', 'SHA-256'], files, f => `<tr><td class="shx-wide">${cell(text(f.filename))}</td><td>${cell(text(f.mime))}</td><td>${has(f.filesize) ? M.formatBytes(f.filesize) : muted('Not stated')}</td><td class="shx-wide vtr-mono">${pivot(text(f.sha256), 'hash') || muted('Not stated')}</td></tr>`, 'files') : ''}
            ${Object.keys(c).length ? head('Contacted while the page loaded') + names('Domains', list(c.domains), totals.domains) + names('IP addresses', list(c.ips), totals.ips) + names('URLs', list(c.urls), totals.urls, 'url') + note('Pages contact many hosts, such as advertising and statistics. A contact does not make a host malicious.') : ''}
            ${list(n.link_domains).length ? head('Links on the page') + names('Linked domains', n.link_domains, n.link_domains_total) + note('The page links to these domains. The scan did not contact them for this reason.') : ''}`;
    }
    function detail(s) {
        if (s.restricted) return note(`This scan is ${s.visibility === 'unknown' ? 'not marked as public' : s.visibility}. MANTIS keeps no address, name or reference of it. Open it in your URLScan.io account.`);
        const place = M.place([text(s.page_city)], text(s.page_country)), stats = plain(s.stats);
        return rows([['Submitted URL', s.submitted, true], ['Final URL', s.final !== s.submitted ? s.final : '', true], ['Redirect', text(s.redirected)], ['Page title', text(s.page_title)], ['Content type', text(s.page_mime)], ['Language', text(s.page_language)], ['HTTP server', text(s.page_server)], ['IP address', s.page_ip ? { html: linked(s.page_ip) } : '', true], ['Reverse DNS', s.page_ptr ? { html: linked(s.page_ptr) } : '', true],
            ['Network', [O.asn(text(s.page_asn)), text(s.page_asnname)].filter(Boolean).join(' ')], ['Location by IP address', place && { html: place }], ['TLS issuer', text(s.tls_issuer)], ['TLS valid from', s.tls_valid_from ? `${time(s.tls_valid_from)}${has(s.tls_valid_days) ? ` for ${count(s.tls_valid_days, 'day')}` : ''}` : ''], ['Certificate age at the scan', has(s.tls_age_days) ? count(s.tls_age_days, 'day') : ''], ['Domain age at the scan', has(s.apex_age_days) ? count(s.apex_age_days, 'day') : ''],
            ['Requests', has(stats.requests) ? Number(stats.requests).toLocaleString() : ''], ['Data', has(stats.data_length) ? M.formatBytes(stats.data_length) : ''], ['Submitted by', [text(s.task_source), text(s.task_method)].filter(Boolean).join(', ')], ['Tags', list(s.task_tags).map(text).join(', ')], ['Brands named by URLScan.io', list(s.brands).map(text).join(', ')],
            ['File', s.file ? [text(s.file.filename), text(s.file.mime), has(s.file.filesize) ? M.formatBytes(s.file.filesize) : ''].filter(Boolean).join(', ') : ''], ['File address', s.file ? M.defangIoc(text(s.file.url)) : '', true], ['Scan ID', copied(s.uuid, 'scan ID'), true], ['References', s.report ? { html: [external(s.report, 'Report at urlscan.io'), s.shot && external(s.shot, 'Screenshot at urlscan.io')].filter(Boolean).join(' &middot; ') } : '']])
            + (s.uuid ? loader({ id: `urlscan|detail|${s.uuid}`, url: '/api/urlscan-result', keyName: 'urlscan_key', body: { uuid: s.uuid }, label: 'Load Scan Details', cost: 'One request.', symbol: 'search', provider: NAME, show: details }) : '');
    }

    // ---- Sections ----
    const network = s => `${pivot(text(s.page_ip), 'ip') || muted('Not stated')}${s.page_asn || s.page_asnname ? `<small>${esc([O.asn(text(s.page_asn)), text(s.page_asnname)].filter(Boolean).join(' '))}</small>` : ''}`;
    const observations = (id, scans) => grid(id, scans, {
        heads: ['Scanned', 'Match', 'Page', 'IP address and network', 'HTTP', 'Verdict'], many: 'scans', always: true, detail, text: s => [s.submitted, s.final, s.page_title, s.page_ip, s.page_asnname, s.page_asn, s.page_server, s.uuid, ...list(s.task_tags), s.file?.filename].map(text).join(' '),
        filters: [{ key: 'match', label: 'Matches', of: s => MATCH[s.match] }, { key: 'verdict', label: 'Verdicts', of: s => VERDICT[s.verdict][1] }, { key: 'visibility', label: 'Visibilities', of: s => VISIBLE[s.visibility] }],
        sort: { match: ['Closest match first', (a, b) => RANK.indexOf(a.match) - RANK.indexOf(b.match) || b.time.localeCompare(a.time)], newest: ['Newest first', (a, b) => b.time.localeCompare(a.time)], oldest: ['Oldest first', (a, b) => a.time.localeCompare(b.time)], page: ['Page', (a, b) => (a.final || a.submitted || '~').localeCompare(b.final || b.submitted || '~')] },
        row: (s, toggle) => `<tr><td class="shx-time cap-time">${toggle}${cell(time(s.time).replace(' UTC', ''))}</td><td>${esc(MATCH[s.match])}</td><td class="shx-wide">${s.restricted ? muted(`${VISIBLE[s.visibility]} scan, details withheld`) : `<span class="vtr-mono">${esc(s.final || s.submitted) || muted('Not stated')}</span>${s.final && s.submitted && s.final !== s.submitted ? `<small>Submitted: <span class="vtr-mono">${esc(s.submitted)}</span></small>` : ''}${s.page_title ? `<small>${esc(text(s.page_title))}</small>` : ''}`}</td>
            <td class="vtr-mono">${s.restricted ? '' : network(s)}</td><td>${cell(s.status)}</td><td>${verdict(s)}</td></tr>`
    });
    function overview(data, scans) {
        const n = plain(data.normalized), size = of => scans.filter(of).length, times = scans.map(s => s.time).filter(Boolean).sort(), limits = plain(data.rate_limit), total = has(n.total) ? n.total : data.total, totals = plain(n.totals);
        const kinds = RANK.filter(k => scans.some(s => s.match === k)).map(k => `${MATCH[k]}: ${size(s => s.match === k)}`), seen = Object.keys(VISIBLE).filter(v => scans.some(s => s.visibility === v)).map(v => `${VISIBLE[v]}: ${size(s => s.visibility === v)}`);
        const judged = size(s => s.verdict === 'flagged' || s.verdict === 'unflagged');
        return rows([['Query', cleanUrl(n.query || data.indicator), true], ['Loaded scans', scans.length.toLocaleString()], ['Found by URLScan.io', has(total) ? `${n.total_capped ? 'At least ' : ''}${Number(total).toLocaleString()}` : Object.entries(totals).map(([k, v]) => `${MATCH[k] || k}: ${Number(v).toLocaleString()}`).join(', ')], ['Loaded scans by match', kinds.join(', ')], ['Flagged by URLScan.io', judged ? `${size(s => s.verdict === 'flagged')} of ${judged} scans with a verdict` : 'No loaded scan has a verdict'],
            ['Scanned between', times.length > 1 ? `${time(times[0])} and ${time(times[times.length - 1])}` : time(times[0])], ['Visibility', seen.join(', ')], ['Requests left', has(limits.remaining) && !data.cached ? `${limits.remaining}${has(limits.limit) ? ` of ${limits.limit}` : ''}${limits.window ? ` for this ${limits.window}` : ''}` : ''], ['Collected by MANTIS', O.collected(data)]])
            + note('These are scans that others made earlier. MANTIS did not visit or submit the address. A contacted match is a page of another site that loaded something from this indicator, which is common for large sites.')
            + (n.withheld ? note(`${count(n.withheld, 'scan')} ${n.withheld === 1 ? 'is' : 'are'} not public and left out, because this lookup used the key of the server.`) : '') + (n.unread ? note(`${count(n.unread, 'record')} could not be read and ${n.unread === 1 ? 'is' : 'are'} not shown.`) : '');
    }
    function sections(source) {
        const data = plain(source), errors = window.IocSilentPush.errors;
        if (data.error) return wrap([['Provider Access & Errors', 'warning', errors([data], NAME)]]);
        const base = scansOf(data), issues = list(data.provider_errors), n = plain(data.normalized);
        if (!base.length) return issues.length || n.withheld ? wrap([['Overview', 'public', data.message ? note(esc(text(data.message))) : ''], ['Provider Access & Errors', 'warning', errors(issues, NAME)]]) : [];
        const kind = text(data.kind || n.query_kind), query = cleanUrl(data.indicator || n.query), job = `urlscan|more|${kind}|${query}|${text(data.collected_at)}`, id = `urlscan|${kind}|${query}|${text(data.collected_at)}|${base.length}|${base[0].uuid || ''}`;
        const all = () => unique([...base, ...(loaded(job) ? scansOf(loaded(job)) : [])]), scans = all(), known = Number(n.total ?? data.total ?? 0) || Math.max(0, ...Object.values(plain(n.totals)).map(Number));
        const button = known > base.length && base.length < 100 && !query.includes('REDACTED') && ['domain', 'ip', 'url', 'hash', 'keyword', 'infra'].includes(kind) ? loader({ id: job, url: '/api/urlscan-more', keyName: 'urlscan_key', body: { kind, value: query, size: 100 }, label: 'Load Up to 100 Scans', cost: kind === 'hash' ? 'Two requests.' : 'One request.', provider: NAME,
            show: () => { extend(id, all()); return note(`The table holds ${count(all().length, 'scan')}, each one once. MANTIS loads at most 100 for one search.`); } }) : '';
        return wrap([['Overview', 'public', overview(data, scans)], ['Scan Observations', 'query_stats', observations(id, scans) + button], ['Provider Access & Errors', 'warning', errors(issues, NAME)]]);
    }
    /** Scans in which a file was downloaded or answered. For the results of a SHA-256. */
    const fileSources = sha256 => `<div class="vtr shx obx" data-ai-withheld>${loader({ id: `urlscan|file|${text(sha256).toLowerCase()}`, url: '/api/urlscan-downloaded-file', keyName: 'urlscan_key', body: { sha256 }, label: 'Search URLScan.io for This File', cost: 'At most two requests.', symbol: 'search', provider: NAME,
        show: answer => sections(answer).map(s => `<h5 class="shx-head">${esc(s.title)}</h5>${s.html}`).join('') || note('URLScan.io has no public scan with this file. This is no sign that the file is safe.') })}</div>`;
    window.IocUrlscan = { sections, details, fileSources };
})();

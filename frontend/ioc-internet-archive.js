/**
 * Internet Archive results: the availability check and the loaded captures of the Wayback Machine. Shared parts are in ioc-captures.js.
 * Only "Load More Archived URLs" sends a request, one for each click. Stored content of archived pages in older lookups is never shown.
 */
(() => {
    const O = window.IocObservations, C = window.IocCaptures, esc = window.MantisUtils.escapeHtml, { rows, external, list, plain } = window.IocVirusTotal.ui;
    const { note, time, wrap, loader, loaded, extend, cleanUrl } = O, text = v => O.flat(v).slice(0, 2000), NAME = 'Internet Archive';

    function captures(data) {
        let found = [];
        if (Array.isArray(data)) {  // the index as it was saved by the first versions
            const heads = Array.isArray(data[0]) ? data[0].map(String) : null;
            found = heads ? data.slice(1).filter(Array.isArray).map(line => Object.fromEntries(heads.map((h, i) => [h, line[i]]))) : data;
        } else {
            const n = plain(data.normalized);
            found = 'normalized' in data ? list(n.captures) : [data.timeline, data.snapshots, data.historical_urls].flatMap(list);
        }
        return C.unique(found.map(C.read).filter(Boolean));
    }
    const checks = data => ('normalized' in data ? [plain(data.normalized).availability] : list(data.availability)).map(plain).filter(a => a.url || a.query_url).map(a => {
        const c = C.read({ timestamp: a.timestamp, original_url: a.url || a.query_url, archived_url: a.archived_url }) || {};
        return { url: cleanUrl(a.url || a.query_url), found: a.available === true, time: c.time || '', status: text(a.status), link: c.archived_url || '' };
    });
    const availability = (found, any) => !found.length ? '' : found.map(a => rows([['Checked URL', a.url, true], ['Answer', a.found ? 'A capture is available' : 'No capture for exactly this URL'], ['Closest capture', time(a.time)], ['HTTP status of that capture', a.status], ['Reference', a.link ? { html: external(a.link, 'Open this capture at web.archive.org') } : '']])).join('')
        + note(any && found.some(a => !a.found) ? 'The check covers only this exact URL. The capture index covers other addresses too, so captures can exist below although this check found none.' : 'The check covers only this exact URL and names one capture. The list of captures comes from the capture index of the archive.');

    const SCOPE = { month: 'Loaded is the first capture of each month for this URL. The archive can have many more.', url: 'Loaded is the first capture of each address, for the first addresses in the order of the index. The dates are those of the loaded captures, not of the whole domain.' };
    function overview(data, items, partial) {
        const n = plain(data.normalized), issues = list(data.provider_errors).map(plain);
        return rows([['Query', cleanUrl(n.query || data.indicator || data.query) || '', true], ...(items.length ? C.metrics(items) : []), ['Coverage', issues.length ? 'Incomplete, a part failed' : partial ? 'Incomplete, the index has more' : items.length ? 'A selection of the archive' : ''], ['Collected by MANTIS', data.collected_at ? O.collected(data) : '']])
            + note(`${SCOPE[n.sample] || (items.length ? 'Loaded is a selection that an older version of MANTIS made. The archive can have many more captures.' : '')} A capture shows what the archive saved at that time. It does not show when a domain was registered, whether the page exists today, or whether it is malicious.`)
            + issues.map(i => note(`${esc(text(i.section))}: ${esc(text(i.message))} The other part of the lookup is shown.`)).join('') + (n.unread ? note(`${n.unread} lines of the index could not be read and are not shown.`) : '');
    }

    const job = (domain, more) => `archive|more|${domain}|${more}`;
    /** Captures of the pages that were loaded after the lookup. Each answer names the next one. */
    function further(domain, more) {
        const items = [], seen = new Set();
        while (more && !seen.has(more)) { seen.add(more); const answer = loaded(job(domain, more)); if (!answer) break; items.push(...captures(answer)); more = text(plain(answer.normalized).more); }
        return { items, next: more && !seen.has(more) ? more : '' };
    }
    function button(id, domain, first, more, base) {
        return loader({ id: job(domain, more), url: '/api/archive-lazy', body: { indicator: domain, more }, label: 'Load More Archived URLs', cost: 'One request for the next 50 addresses.', symbol: 'history', provider: NAME, show: () => {
            const f = further(domain, first);
            extend(id, C.unique([...base, ...f.items]));
            return f.next ? button(id, domain, first, f.next, base) : note('The index has no more addresses for this domain.');
        } });
    }
    function sections(source) {
        const data = Array.isArray(source) ? source : plain(source), errors = window.IocSilentPush.errors;
        if (data.error) return wrap([['Provider Access & Errors', 'warning', errors([data], NAME)]]);
        const base = captures(data), found = Array.isArray(data) ? [] : checks(data), n = plain(data.normalized), issues = list(data.provider_errors);
        if (!base.length && !found.some(a => a.found)) return issues.length ? wrap([['Archive Availability', 'event_available', availability(found, false)], ['Provider Access & Errors', 'warning', errors(issues, NAME)]]) : [];
        const domain = text(data.indicator), first = text(n.more), more = further(domain, first), items = C.unique([...base, ...more.items]), id = `archive|${cleanUrl(domain || data.query)}|${text(data.collected_at)}|${base.length}|${base[0]?.timestamp || ''}`;
        return wrap([['Overview', 'public', overview(Array.isArray(data) ? {} : data, items, !!n.incomplete)], ['Archive Availability', 'event_available', availability(found, items.length > 0)],
            ['Archived URL Observations', 'history', items.length ? C.table(id, items, {}) + (first ? button(id, domain, first, first, base) : '') : ''], ['Provider Access & Errors', 'warning', errors(issues, NAME)]]);
    }
    window.IocInternetArchive = { sections };
})();

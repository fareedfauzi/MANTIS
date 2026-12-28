/** C2 and attack tool exposure: saved search index observations of this MANTIS. */
(() => {
    const O = window.IocObservations, L = window.IocLocal, M = window.MantisUtils, esc = M.escapeHtml, { rows, list, plain, has } = window.IocVirusTotal.ui, { note, cell, uniq } = O, { text } = L;
    const STATUS = { current: ['Current', 'In the last check of this tool'], stale: ['Stale', 'In the last check, which is more than a week old'], historical: ['Historical', 'Not in the last check any more'] };
    const statusOf = hit => STATUS[hit.status] ? hit.status : hit.in_latest_snapshot ? 'current' : 'historical';
    function sections(source) {
        const data = plain(source), items = list(data.matches).map(plain).filter(h => has(h.value));
        if (!items.length) return [];
        const providers = h => list(h.providers).map(p => text(p, 60)).filter(Boolean), of = key => items.filter(h => statusOf(h) === key), all = uniq(items.flatMap(providers)), place = h => `${text(h.value, 255)}${h.port ? `:${h.port}` : ''}`;
        const observed = O.grid(`c2|${text(items[0].value, 255)}|${items.length}|${text(items[0].last_checked, 40)}`, items, { heads: ['Tool', 'Host, port and service', 'State', 'Search indexes', 'First saved', 'Last checked'], many: 'observations', sizes: [10, 25], text: h => [h.name, h.category, h.value, h.port, h.service, h.title, h.country, ...providers(h)].map(v => O.flat(v)).join(' '),
            filters: [{ key: 'state', label: 'States', of: h => STATUS[statusOf(h)][0] }, { key: 'tool', label: 'Tools', of: h => text(h.name || h.tool_id, 80) }], sort: { newest: ['Last checked first', (a, b) => text(b.last_checked).localeCompare(text(a.last_checked))], tool: ['Tool', (a, b) => text(a.name).localeCompare(text(b.name))] },
            row: h => `<tr><td class="shx-wide">${esc(text(h.name || h.tool_id, 80))}<small>${esc(text(h.category, 80))}</small></td><td class="shx-wide"><span class="vtr-mono">${esc(M.defangIoc(place(h)))}</span>${has(h.service) || has(h.title) ? `<small>${esc([text(h.service, 80), text(h.title, 160)].filter(Boolean).join(', '))}</small>` : ''}</td><td>${STATUS[statusOf(h)][0]}</td><td>${esc(providers(h).join(', ')) || cell('')}${has(h.confidence) ? `<small>${esc(text(h.confidence, 60))}</small>` : ''}</td><td class="cap-time">${cell(O.time(h.first_checked))}</td><td class="cap-time">${cell(O.time(h.last_checked))}</td></tr>` });
        const newest = items.map(h => text(h.last_checked, 40)).sort().pop();
        return L.cards([
            ['Overview', 'cell_tower', rows([['Saved observations', items.length], ['Tools', uniq(items.map(h => text(h.name || h.tool_id, 80))).join(', ')], ['Countries', uniq(items.map(h => text(h.country, 60))).join(', ')], ...Object.entries(STATUS).map(([key, [label]]) => [label, of(key).length || ''])]) + note(esc(text(data.note, 400) || 'Saved passive search index leads. A match does not confirm an active or malicious server.'))],
            ['Observations', 'dns', observed + note(Object.values(STATUS).map(([label, means]) => `${label}: ${means.charAt(0).toLowerCase()}${means.slice(1)}.`).join(' ')) + note('The confidence only counts the search indexes that returned the host. They scan the same internet, so agreement does not prove what runs there.')],
            ['Searches Behind the Observations', 'account_tree', !items.some(h => list(h.queries).length || has(h.observed_by_provider)) ? '' : O.folded(['Search index', 'Observations', 'Last seen by it', 'Searches'], all, p => { const mine = items.filter(h => providers(h).includes(p)), only = mine.filter(h => providers(h).length === 1); return `<tr><td>${esc(p)}</td><td>${mine.length}</td><td class="cap-time">${cell(O.time(only.map(h => text(h.observed_by_provider, 40)).sort().pop()))}</td><td class="shx-wide vtr-mono">${cell(O.some(uniq(only.flatMap(h => list(h.queries).map(q => text(q, 200)))), 3))}</td></tr>`; }, 'search indexes')],
            ['Dataset Freshness', 'schedule', L.dataset(data, 'Stored observations', items.length, data.total, [['Newest check of this host', O.time(newest)]]) + note('MANTIS collects these records only in C2 & Attack Tool Exposure. This lookup sent no request.')]
        ], all.some(M.aiWithheld));
    }
    window.IocC2Exposure = { sections };
})();

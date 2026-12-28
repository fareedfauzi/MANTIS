/** Articles that MANTIS collected: CTI Articles and Local RSS. They stay two sources with their own databases. */
(() => {
    const O = window.IocObservations, L = window.IocLocal, M = window.MantisUtils, esc = M.escapeHtml, { rows, list, plain, has } = window.IocVirusTotal.ui, { note, cell, uniq } = O, { text } = L;
    const NAMES = { hashes: 'hashes', domains: 'domains', ips: 'addresses', urls: 'URLs', cves: 'CVEs', attack: 'ATT&CK IDs', asn: 'AS numbers' };
    const day = v => { const s = O.flat(v), m = /^\d{4}-\d\d-\d\d/.exec(s); if (m) return s; const d = new Date(s); return s && !Number.isNaN(d.getTime()) ? d.toISOString() : ''; };
    /** Same story of several feeds. Older lookups hold each copy as an article of its own. */
    function read(data) {
        const seen = new Map();
        for (const a of [...list(data.articles), ...list(data.results), ...list(data.data)].map(plain)) {
            if (!has(a.title) && !has(a.url || a.link)) continue;
            const url = L.web(a.canonical_url || a.url || a.link), exact = has(a.role) || a.match === 'exact' || (!a.match && has(a.matched_type) && a.matched_type !== 'title') || /indicator|exact|ioc/i.test(text(a.matched_on)), key = url.split(/[?#]/)[0].replace(/\/$/, '').toLowerCase() || `id-${a.id ?? a.title}`;
            const counts = Object.entries(plain(a.indicator_counts)).filter(([k, n]) => NAMES[k] && n > 0).map(([k, n]) => `${n} ${NAMES[k]}`), found = list(a.matches).map(plain).map(m => text(m.value, 300)), value = text(a.observed, 300) || (exact ? text(a.matched_value, 300) : '');
            const one = { id: a.id, title: text(a.title, 400) || 'Untitled', source: text(a.source || a.source_feed, 120), via: uniq([text(a.via, 80), ...list(a.also_from).map(s => text(s, 80))]), author: text(a.author, 120).replace(/^\S+@\S+\s*\(([^)]+)\)$/, '$1').replace(/\S+@\S+/g, '').trim(), date: day(a.published || a.published_date), dated: a.date_known !== false, url, category: text(a.category, 60), excerpt: text(a.excerpt, 700), exact, role: text(a.role || a.matched_role, 30), how: exact ? 'Exact indicator' : text(a.matched_on, 80) || (a.match === 'title' || a.matched_type === 'title' ? 'Words in the title' : 'Words in the article'), values: uniq([value, ...found]), counts };
            if (seen.has(key)) { const first = seen.get(key); first.via = uniq([...first.via, one.source].filter(s => s !== first.source)); first.values = uniq([...first.values, ...one.values]); } else seen.set(key, one);
        }
        return [...seen.values()];
    }
    /** id is cti_articles, cti_mentions or rss_intel. */
    function sections(id, source, indicator = '') {
        const data = plain(source), items = read(data);
        if (!items.length) return [];
        const rss = id === 'rss_intel', key = `${id}|${text(indicator, 200)}|${items.length}|${items[0].title}`, period = L.periods(items, a => a.date.slice(0, 10)), exact = items.filter(a => a.exact), publishers = L.tagsOf(items, a => [a.source || 'Not stated']), refs = exact.filter(a => a.values.length);
        const table = O.grid(key, items, { heads: ['Article', 'Published', 'Match'], many: 'articles', always: true, sizes: [10, 25, 50], text: a => [a.title, a.source, a.author, a.category, a.excerpt, ...a.values].join(' '), head: (all, chosen) => period.bars('Publication timeline', chosen, 'articles'),
            filters: [{ key: 'match', label: 'Matches', of: a => a.how }, { key: 'source', label: 'Sources', of: a => a.source || 'Not stated' }, { key: 'category', label: 'Categories', of: a => a.category || 'Not stated' }, { key: 'period', label: period.label, of: period.of }], sort: { newest: ['Newest first', (a, b) => b.date.localeCompare(a.date)], relevance: ['Best match first', () => 0], oldest: ['Oldest first', (a, b) => (a.date || '~').localeCompare(b.date || '~')] },
            row: (a, toggle) => `<tr><td class="shx-wide ork-title">${toggle}${!rss && has(a.id) ? `<button type="button" class="ti-linkbtn cti-open-article" data-article-id="${esc(a.id)}" aria-haspopup="dialog">${esc(a.title)}</button>` : L.web(a.url) ? L.anchor(a.url, a.title) : esc(a.title)}<small>${esc([a.source, a.category].filter(Boolean).join(' · '))}</small></td><td class="cap-time">${a.date ? esc(O.time(a.date)) : cell('')}${a.dated ? '' : '<small>Date of collection</small>'}</td><td class="shx-wide">${esc(a.how)}${a.exact && a.values.length ? `<small>${esc(O.some(a.values.map(v => M.defangIoc(v)), 3))}</small>` : ''}</td></tr>`,
            detail: a => `${a.excerpt ? `<p class="vtr-note">${esc(a.excerpt)}</p>` : ''}${rows([['Author', a.author], ['Also delivered by', a.via.join(', ')], ['Indicators in the article', a.counts.join(', ')], ['Original page', a.url ? { html: L.anchor(a.url, a.url) } : '']])}` });
        return L.cards([
            ['Overview', rss ? 'rss_feed' : 'article', rows([['Articles', items.length.toLocaleString()], ['Name the exact indicator', exact.length || 'None'], ['Only words match', items.length - exact.length || ''], ['Publishers', publishers.length]]) + note('An article names the searched value. This is context and no verdict. Articles often repeat one original report.')],
            ['Matching Articles', 'list_alt', table],
            ['Match Type & Indicator References', 'checklist', refs.length ? O.folded(['Indicator in the article', 'Role', 'Article'], refs.flatMap(a => a.values.map(v => [v, a])), ([v, a]) => `<tr><td class="shx-wide vtr-mono">${esc(M.defangIoc(v))}</td><td>${cell({ indicator: 'Indicator', reference: 'Reference' }[a.role] || '')}</td><td class="shx-wide">${esc(a.title)}</td></tr>`, 'references') + (refs.some(a => a.role) ? note('Reference: the article links to or names the value, for example as its source. It is not listed as an indicator of the threat.') : '') : ''],
            ['Source & Publication Information', 'newspaper', O.folded(['Source', 'Articles', 'Newest'], publishers, ([name, n]) => `<tr><td class="shx-wide">${esc(name)}</td><td>${n}</td><td class="cap-time">${cell(items.filter(a => (a.source || 'Not stated') === name).map(a => a.date.slice(0, 10)).sort().pop())}</td></tr>`, 'sources')],
            ['Dataset Coverage', 'schedule', L.dataset(data, 'Stored articles', Number.isFinite(data.stories) ? data.stories : items.length, data.stories < data.total && list(data.articles).length ? undefined : data.total, Number.isFinite(data.stories) && data.total > data.stories ? [['Articles with this indicator', L.whole(data.total)]] : []) + note(rss ? 'Local RSS stores one Malware.News feed. The same articles can appear in Malware.News and CTI Articles, so they are no independent sources.' : 'Only articles that MANTIS collected are searched. No match does not show that nothing was published.')]]);
    }
    window.IocCtiArticles = { sections };
})();

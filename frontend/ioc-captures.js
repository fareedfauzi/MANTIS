/**
 * Captures of the web archives Internet Archive and Common Crawl: charts, filters and the table of the loaded captures.
 * capture: { timestamp, time, original_url, status, mime_type, mime_detected, digest, length, revisit, archived_url, crawl, languages, encoding }
 * Nothing here sends a request, and no archived page is loaded.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, more, external, plain, has } = window.IocVirusTotal.ui;
    const { copied, cell, muted, note, time, grid, uniq, cleanUrl, pivot } = O, text = v => O.flat(v).slice(0, 2000);
    const REFERENCE = /^https?:\/\/web\.archive\.org\/web\/\d{14}\//;

    /** A capture in the form above. Reads the names of older lookups too, also dates without a time. */
    function read(row) {
        const r = plain(row), pick = (...names) => names.map(n => text(r[n])).find(v => v && v !== '-') || '', stamp = pick('timestamp').replace(/\D/g, '');
        const m = /^(\d{4})(\d\d)(\d\d)(?:(\d\d)(\d\d)(\d\d))?$/.exec(stamp), url = cleanUrl(pick('original_url', 'original', 'url')), link = pick('archived_url').replace(/^http:/, 'https:'), mime = pick('mime_type', 'mimetype').toLowerCase();
        if (!m || !url || Number(m[2]) > 12 || Number(m[3]) > 31) return null;
        const reference = REFERENCE.test(link) ? cleanUrl(link) : '';
        return { timestamp: stamp, time: `${m[1]}-${m[2]}-${m[3]}${m[4] ? `T${m[4]}:${m[5]}:${m[6]}Z` : ''}`, year: m[1], original_url: url, status: /^\d{3}$/.test(pick('status', 'statuscode', 'http_status')) ? pick('status', 'statuscode', 'http_status') : '', mime_type: mime, mime_detected: pick('mime_detected').toLowerCase(),
            digest: pick('digest'), length: /^\d+$/.test(pick('length')) ? Number(pick('length')) : null, revisit: mime === 'warc/revisit', archived_url: reference.includes('REDACTED') ? '' : reference, crawl: pick('crawl'), languages: pick('languages'), encoding: pick('encoding') };
    }
    /** Each capture once. Two captures with the same digest are still two captures. */
    const unique = found => [...new Map(found.map(c => [[c.timestamp, c.original_url, c.digest, c.status].join('|'), c])).values()];

    const status = c => /^[2-5]/.test(c.status) ? `${c.status[0]}xx` : 'Other or unknown';
    const declared = c => c.revisit ? 'Revisit record' : c.mime_type || 'Not stated';
    const group = (items, of) => { const n = new Map(); items.forEach(c => n.set(of(c), (n.get(of(c)) || 0) + 1)); return [...n].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)); };
    const summary = items => { const times = items.map(c => c.time).sort(); return { first: times[0] || '', last: times[times.length - 1] || '', urls: uniq(items.map(c => c.original_url)).length, digests: uniq(items.map(c => c.digest)).length }; };

    function years(items, chosen) {
        const n = new Map(group(items, c => c.year).map(y => [y.name, y.count])), all = [...n.keys()].map(Number).sort((a, b) => a - b);
        return O.bars('Loaded captures by year', 'year', Array.from({ length: all[all.length - 1] - all[0] + 1 }, (_, i) => String(all[0] + i)).map(y => ({ value: y, label: y, count: n.get(y) || 0 })), chosen, 'captures');
    }
    function ranked(title, key, items, of, chosen) {
        const found = group(items, of);
        if (found.length < 2) return found[0] && found[0].name !== 'Not stated' ? `<div><h5 class="shx-head">${title}</h5>${note(`All loaded captures: ${esc(found[0].name)}`)}</div>` : '';
        return `<div><h5 class="shx-head">${title}</h5>${M.rankList(found.slice(0, 6), { name: r => esc(r.name), denominator: items.length, attrs: r => `data-obs-set="${esc(`${key}=${r.name}`)}" aria-pressed="${chosen[key] === r.name}"` })}${found.length > 6 ? note(`${found.length - 6} more types are in the filter.`) : ''}</div>`;
    }
    function digests(id, items) {
        const map = new Map();
        items.filter(c => c.digest).forEach(c => map.set(c.digest, [...(map.get(c.digest) || []), c]));
        const found = [...map].map(([digest, list]) => ({ digest, n: list.length, urls: uniq(list.map(c => c.original_url)).length, ...summary(list) }));
        if (!found.some(d => d.n > 1)) return '';
        return more('Captures with the same content digest', grid(`${id}|digests`, found, { heads: ['Content digest', 'Loaded captures', 'URLs', 'Earliest', 'Latest'], many: 'digests', text: d => d.digest, sort: { n: ['Most captures first', (a, b) => b.n - a.n], time: ['Latest first', (a, b) => b.last.localeCompare(a.last)] },
            row: d => `<tr><td class="shx-wide vtr-mono">${copied(d.digest, 'digest').html}</td><td>${d.n}</td><td>${d.urls}</td><td class="shx-time">${esc(time(d.first))}</td><td class="shx-time">${esc(time(d.last))}</td></tr>` })
            + note('The same digest suggests the same stored content, not that the whole page looked the same. A different digest does not show an important change.'), `${found.filter(d => d.n > 1).length} repeated`);
    }

    const size = n => has(n) ? M.formatBytes(n) : '';
    const by = pick => (a, b) => text(pick(a)).localeCompare(text(pick(b)), undefined, { numeric: true });
    /** The loaded captures. opt: { crawl: true for a crawl column instead of the archive link, digestHint } */
    function table(id, items, opt) {
        const facts = c => rows([['URL', { html: `${esc(c.original_url)}` }, true], ['Captured', time(c.time.replace(/:(\d\d)Z$/, ':$1Z'))], ['Capture timestamp', c.timestamp, true], ['Crawl', c.crawl, true], ['HTTP status when captured', c.status], ['Declared type', c.revisit ? '' : c.mime_type], ['Type detected by the crawler', c.mime_detected],
            ['Revisit record', c.revisit ? 'The archive saw content that it had already stored and saved only a reference. This does not prove that nothing changed.' : ''], ['Languages', c.languages], ['Encoding', c.encoding], ['Compressed record in the archive', has(c.length) ? `${size(c.length)}. This is not the size of the page.` : ''], ['Content digest', copied(c.digest, 'digest'), true], ['Reference', c.archived_url ? { html: external(c.archived_url, 'Open this capture at web.archive.org') } : '']]);
        const both = items.some(c => c.mime_detected);
        return grid(id, items, {
            heads: ['Captured (UTC)', 'URL', 'HTTP', 'Type', 'Record', 'Content digest', opt.crawl ? 'Crawl' : 'Archive'], many: 'captures', always: true, date: c => c.time.slice(0, 10), text: c => [c.original_url, c.digest, c.mime_type, c.mime_detected, c.crawl, c.time].join(' '), detail: facts,
            filters: [{ key: 'year', label: 'Years', of: c => c.year }, { key: 'status', label: 'HTTP results', of: status }, { key: 'mime', label: both ? 'Declared types' : 'Types', of: declared }, ...(both ? [{ key: 'detected', label: 'Detected types', of: c => c.mime_detected || 'Not stated' }] : [])],
            sort: { newest: ['Newest first', (a, b) => b.timestamp.localeCompare(a.timestamp)], oldest: ['Oldest first', (a, b) => a.timestamp.localeCompare(b.timestamp)], url: ['URL', by(c => c.original_url)], size: ['Largest record first', (a, b) => (b.length ?? -1) - (a.length ?? -1)] },
            head: (all, chosen) => all.length < 2 ? '' : `${years(all, chosen)}<div class="cap-split">${ranked('HTTP results', 'status', all, status, chosen)}${ranked(both ? 'Declared content types' : 'Content types', 'mime', all, declared, chosen)}${both ? ranked('Detected content types', 'detected', all, c => c.mime_detected || 'Not stated', chosen) : ''}</div>`,
            row: (c, toggle) => `<tr><td class="shx-time cap-time">${toggle}${esc(time(c.time)).replace(' UTC', '')}</td><td class="shx-wide vtr-mono">${c.original_url.includes('REDACTED') ? esc(c.original_url) : pivot(c.original_url, 'url')}</td><td>${cell(c.status)}</td><td>${c.revisit ? 'Revisit record' : cell(c.mime_type || c.mime_detected)}</td><td class="shx-time">${size(c.length) || muted('Not stated')}</td>
                <td class="vtr-mono" title="${esc(c.digest)}">${c.digest ? `${esc(c.digest.slice(0, 10))}${c.digest.length > 10 ? '…' : ''}` : muted('None')}</td><td class="shx-time">${opt.crawl ? cell(c.crawl.replace('CC-MAIN-', '')) : c.archived_url ? external(c.archived_url, 'Open') : muted('No link')}</td></tr>`
        }) + digests(id, items);
    }
    const metrics = items => { const s = summary(items); return [['Loaded captures', items.length.toLocaleString()], ['Unique URLs in them', s.urls.toLocaleString()], ['Unique content digests', s.digests ? s.digests.toLocaleString() : ''], ['Earliest loaded capture', time(s.first)], ['Latest loaded capture', time(s.last)]]; };
    window.IocCaptures = { read, unique, table, metrics };
})();

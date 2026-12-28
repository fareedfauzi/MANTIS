/** Common Crawl results: captures of a domain in the newest crawl, and which crawls were not checked. Shared parts are in ioc-captures.js. Nothing here sends a request. */
(() => {
    const O = window.IocObservations, C = window.IocCaptures, M = window.MantisUtils, esc = M.escapeHtml, { rows, list, plain, count } = window.IocVirusTotal.ui;
    const { note, wrap, grid, muted } = O, text = v => O.flat(v).slice(0, 300), NAME = 'Common Crawl';
    const STATE = { observations: ['info', 'Captures found'], empty: ['neutral', 'No captures'], failed: ['high', 'Failed'], unchecked: ['neutral', 'Not checked'] };

    function coverage(id, crawls) {
        if (!crawls.length) return '';
        const name = c => (STATE[c.state] || STATE.unchecked)[1], order = c => ['observations', 'empty', 'failed'].includes(c.state) ? 0 : 1, checked = crawls.filter(c => !order(c));
        const row = c => `<tr><td class="vtr-mono">${esc(text(c.id))}</td><td class="shx-time">${c.from || c.to ? `${esc(text(c.from)) || 'Not stated'} to ${esc(text(c.to)) || 'not stated'}` : muted('Not stated')}</td><td>${M.badge((STATE[c.state] || STATE.unchecked)[0], name(c))}${c.reason ? `<small>${esc(text(c.reason))}</small>` : ''}</td><td>${typeof c.loaded === 'number' ? c.loaded : muted('Unknown')}</td></tr>`;
        const heads = ['Crawl', 'Period', 'Lookup', 'Loaded captures'], rest = crawls.filter(order);
        return grid(`${id}|checked`, checked, { heads, many: 'crawls', text: c => text(c.id), row })
            + (rest.length ? window.IocVirusTotal.ui.more('Crawls that were not checked', grid(`${id}|rest`, rest, { heads, many: 'crawls', text: c => [c.id, c.from, c.to].map(text).join(' '), sort: { newest: ['Newest first', (a, b) => rest.indexOf(a) - rest.indexOf(b)] }, row }), `${rest.length}`) + note('A lookup searches only the newest crawl. Nothing is known about this domain in the others.') : '');
    }
    function sections(source) {
        const data = plain(source), errors = window.IocSilentPush.errors;
        if (data.error) return wrap([['Provider Access & Errors', 'warning', errors([data], NAME)]]);
        const n = plain(data.normalized), saved = !('normalized' in data), items = C.unique(list(saved ? data.observations : n.captures).map(C.read).filter(Boolean));
        if (!items.length) return [];
        const id = `commoncrawl|${text(n.query || data.query)}|${text(data.collected_at)}|${items.length}|${items[0].timestamp}`, crawls = list(n.collections).map(plain).length ? list(n.collections).map(plain) : [...new Set(items.map(c => c.crawl).filter(Boolean))].map(c => ({ id: c, state: 'observations', loaded: items.filter(i => i.crawl === c).length }));
        const checked = crawls.filter(c => c.state !== 'unchecked').length, limits = [n.limit && `The lookup stops at ${n.limit} captures, so more can exist in this crawl.`, n.cut && 'The answer ended early. The captures that arrived completely are shown.', n.unread && `${count(n.unread, 'line')} of the answer could not be read and ${n.unread === 1 ? 'is' : 'are'} not shown.`].filter(Boolean);
        const overview = rows([['Query', text(n.query || data.query), true], ...C.metrics(items), ['Crawls checked', crawls.length ? `${checked} of ${crawls.length}${saved ? ' named in this saved lookup' : ''}` : ''], ['Coverage', limits.length ? 'Incomplete, see below' : 'The newest crawl only'], ['Collected by MANTIS', data.collected_at ? O.collected(data) : ''], ['Source', 'Common Crawl, commoncrawl.org']])
            + note('MANTIS asks only for captures with HTTP status 200, from the newest crawl. They do not show when a domain was registered, whether a page exists today, or whether it is malicious.') + limits.map(l => note(esc(l))).join('');
        return wrap([['Overview', 'public', overview], ['Crawl Index Coverage', 'inventory_2', coverage(id, crawls)], ['Archived URL Observations', 'history', C.table(id, items, { crawl: true })]]);
    }
    window.IocCommonCrawl = { sections };
})();

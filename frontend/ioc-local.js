/** Parts that the cards of all local sources share: state and age of the dataset, links and tables. Nothing here loads anything from the internet. */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, list, plain, has } = window.IocVirusTotal.ui, { note, muted, uniq } = O;
    const text = (value, limit = 300) => O.flat(value).replace(/\s+/g, ' ').trim().slice(0, limit);
    const whole = value => Number.isFinite(value) ? value.toLocaleString() : '';
    const STATE = { ready: 'Up to date', empty: 'No local data yet', stale: 'Out of date', initializing: 'Still being prepared', partial: 'Partly available', unavailable: 'Not readable', disabled: 'Switched off' };
    const WORDS = { repositories: 'Repositories', repositories_indexed: 'Repositories in the index', catalogs: 'Catalogs', catalogs_stored: 'Stored catalogs', missing: 'Not stored', feeds: 'Feeds', tools_checked: 'Tools with a saved check', tools_total: 'Tools that can be checked',
        first_post: 'First stored post', last_post: 'Last stored post', accounts: 'Accounts', accounts_active: 'Active accounts', last_stored_article: 'Date of the last stored article' };
    /** loaded and total describe the matches. Lookups that were saved before this exists have no dataset, and that is said. */
    function dataset(data, unit, loaded, total, extra = []) {
        const d = plain(data.dataset), progress = plain(d.progress), known = has(d.state);
        return rows([['Matches', `${whole(loaded)}${Number.isFinite(total) && total > loaded ? ` loaded of ${whole(total)}` : ''}`], ['Local data', known ? STATE[d.state] || d.state : 'Not recorded'], ['Last synchronized', d.updated_at && !/^1970-/.test(d.updated_at) ? O.time(d.updated_at) : known ? 'Never' : 'Not recorded'], [unit, whole(d.records)],
            ...Object.entries(WORDS).filter(([key]) => has(d[key])).map(([key, label]) => [label, Array.isArray(d[key]) ? O.some(d[key].map(v => text(v, 80)), 6) : /_post$|_article$/.test(key) ? O.time(d[key]) : Number.isFinite(d[key]) ? whole(d[key]) : text(d[key])]),
            ...(has(progress.phase) ? [['Index in progress', `${text(progress.current_repo_label || progress.phase)}, ${progress.completed_repos ?? 0} of ${progress.total_repos ?? '?'} repositories`]] : []), ...extra])
            + (d.state === 'stale' ? note('The local copy is out of date, so newer records can be missing.') : d.state === 'partial' ? note('Only a part of the local data was searched, so matches can be missing.') : d.syncing ? note('A synchronization is running now.') : '')
            + (Number.isFinite(total) && total > loaded ? note(`Only the first ${whole(loaded)} matches are loaded. Filters and counts describe these.`) : '');
    }
    /** Cards from [title, icon, html]. createIntelCard marks the sources that AI requests must leave out. */
    const cards = (parts, withheld = false) => parts.filter(([, , body]) => body && body.trim()).map(([title, icon, body]) => ({ title, icon, html: `<div class="vtr shx obx"${withheld ? ' data-ai-withheld' : ''}>${body}</div>` }));
    /** A web address for a click by the analyst. Only http and https, without logins. */
    const web = value => { try { const u = new URL(O.flat(value)); return /^https?:$/.test(u.protocol) && !u.username && !u.password ? u.href : ''; } catch { return ''; } };
    const anchor = (url, label) => web(url) ? `<a class="tgm-link" href="${esc(web(url))}" target="_blank" rel="noopener noreferrer">${esc(text(label, 200) || new URL(web(url)).hostname)}</a>` : muted('None');
    const refs = (values, many = 'references') => { const urls = uniq(list(values).map(web)); return urls.length ? O.folded(['Source', 'Reference'], urls, u => `<tr><td>${esc(new URL(u).hostname.replace(/^www\./, ''))}</td><td class="shx-wide">${anchor(u, u)}</td></tr>`, many) : ''; };
    const tagsOf = (items, of) => [...items.reduce((map, item) => { uniq(of(item)).forEach(t => map.set(t, (map.get(t) || 0) + 1)); return map; }, new Map())].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    /** Months, or years when the records span more than two years. */
    function periods(items, date) {
        const days = items.map(date).filter(d => /^\d{4}-\d\d/.test(d)).sort(), months = uniq(days.map(d => d.slice(0, 7)));
        const size = days.length && Number(days[days.length - 1].slice(0, 4)) * 12 + Number(days[days.length - 1].slice(5, 7)) - Number(days[0].slice(0, 4)) * 12 - Number(days[0].slice(5, 7)) > 24 ? 4 : 7;
        const of = item => /^\d{4}-\d\d/.test(date(item)) ? date(item).slice(0, size) : 'No date';
        return { of, label: size === 4 ? 'Years' : 'Months', bars: (title, chosen, many) => months.length > 1 ? O.bars(title, 'period', uniq(days.map(d => d.slice(0, size))).map(value => ({ value, label: size === 4 ? value : value.slice(2), count: items.filter(i => of(i) === value).length })), chosen, many) : '' };
    }
    /** Below the state of a lookup without a match, so the reader sees what the answer is worth. */
    const UNITS = { offensive_ai_intel: 'Stored records', c2_exposure: 'Stored observations', yara_forge: 'Rules in the index', misp_galaxy: 'Stored records', threat_actor_knowledge: 'Stored records', malware_tools_knowledge: 'Stored records', vulnerability_intel: 'Stored vulnerabilities', rss_intel: 'Stored articles', cti_articles: 'Stored articles', x_monitor: 'Stored posts' };
    function stateExtra(id, results) {
        const data = plain(results[id] || (id === 'cti_articles' ? results.cti_mentions : null));
        return UNITS[id] && data.dataset ? `<div class="vtr shx obx">${dataset(data, UNITS[id], 0, 0)}</div>` : '';
    }
    window.IocLocal = { text, whole, dataset, cards, web, anchor, refs, tagsOf, periods, stateExtra };
})();

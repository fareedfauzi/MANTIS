/**
 * Posts on X in saved lookups. IOC Search does not search them any more, because TwitterAPI.io ended its service. Shared parts are in ioc-observations.js.
 * A post that names an indicator is a statement of its author and no verdict. No profile, picture or embedded post is loaded.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, list, plain, has, count } = window.IocVirusTotal.ui, { note, cell, muted, grid, bars, uniq, time } = O;
    const LABEL = 'TwitterAPI.io', text = (v, limit = 2000) => O.flat(v).replace(/[^\s@]+@[^\s@]+\.[a-z]{2,}/gi, '[address removed]').replace(/\s+/g, ' ').trim().slice(0, limit);
    const date = v => { const raw = O.flat(v); if (/^\d{4}-\d\d-\d\d/.test(raw)) return raw; const at = raw ? new Date(raw) : null; return at && !Number.isNaN(+at) ? at.toISOString().replace(/\.\d+Z$/, 'Z') : ''; };
    const KIND = { exact: 'Whole indicator', mention: 'Part of the text', '': 'Not in the text' }, TYPES = [['urls', 'URL'], ['domains', 'Domain'], ['ips', 'IP address'], ['hashes', 'File hash'], ['cves', 'CVE']];
    const link = id => `<a class="tgm-link" href="https://x.com/i/web/status/${esc(id)}" target="_blank" rel="noopener noreferrer">Open the post on X</a>`;
    /** Web addresses and host names in a post cannot be clicked and cannot be copied as live addresses. */
    const safe = v => esc(v.replace(/https?:\/\//gi, s => s.replace(/tt/i, 'xx')).replace(/(\w)\.(?=[a-z\d])/gi, '$1[.]'));
    function read(value) {
        const t = plain(value), id = O.flat(t.id), iocs = plain(t.iocs), own = u => /^https?:\/\/(t\.co|(www\.)?(x|twitter)\.com)(\/|$)/i.test(u);
        return { id: /^\d{1,25}$/.test(id) ? id : '', text: text(t.text), author: text(plain(t.author).username || (typeof t.author === 'string' ? t.author : ''), 40).replace(/^@/, ''), at: date(t.created_at), match: t.match === 'exact' || t.match === 'mention' ? t.match : '', defanged: t.defanged === true, tags: uniq((list(t.hashtags).length ? list(t.hashtags) : list(iocs.hashtags)).map(x => text(x, 60).replace(/^#/, ''))),
            refers: list(t.refers_to).map(String).concat([t.quoted_tweet, t.retweeted_tweet].map(x => O.flat(plain(x).id))).filter(Boolean), found: TYPES.flatMap(([key, label]) => list(iocs[key]).map(v => O.flat(v)).filter(v => v && !own(v) && (key !== 'urls' || /^https?:/i.test(v))).map(v => ({ type: label, value: key === 'urls' ? O.cleanUrl(v) : v }))) };
    }
    const posts = value => { const seen = new Map(); list(value).map(read).forEach(p => { if (p.id && !seen.has(p.id)) seen.set(p.id, p); }); return [...seen.values()]; };
    function detail() {
        return p => rows([['Text', { html: safe(p.text) }], ['Published', time(p.at)], ['Account', p.author ? `@${p.author}` : ''], ['Post ID', O.copied(p.id, 'post ID'), true], ['Refers to post', p.refers.join(', ')], ['Hashtags', p.tags.map(t => `#${t}`).join(', ')], ['Indicators in the post', p.found.length ? { html: p.found.map(f => `<span class="vtr-mono">${esc(M.defangIoc(f.value))}</span> <span class="vtr-muted">${f.type}</span>`).join('<br>') } : ''], ['Original', { html: link(p.id) }]]);
    }
    function table(id, items, matched = items.some(p => p.match)) {
        return grid(id, items, { heads: ['Published', 'Post', 'Account', ...(matched ? ['Match'] : [])], many: 'posts', always: true, sizes: [10, 25], detail: detail(), date: p => p.at.slice(0, 10), text: p => [p.text, p.author, p.tags.join(' '), ...p.found.map(f => f.value)].join(' '),
            filters: [...(matched ? [{ key: 'match', label: 'Matches', of: p => KIND[p.match] }] : []), { key: 'day', label: 'Days', of: p => p.at.slice(0, 10) || 'No date' }], sort: { newest: ['Newest first', (a, b) => b.at.localeCompare(a.at)], oldest: ['Oldest first', (a, b) => (a.at || '~').localeCompare(b.at || '~')] },
            row: (p, toggle) => `<tr><td class="cap-time">${toggle}${cell(time(p.at))}</td><td class="shx-wide">${safe(p.text.length > 220 ? `${p.text.slice(0, 220)}...` : p.text) || muted('No text')}</td><td>${p.author ? `@${esc(p.author)}` : muted('Not stated')}</td>${matched ? `<td>${KIND[p.match]}${p.defanged ? '<small>written defanged</small>' : ''}</td>` : ''}</tr>` });
    }
    const CLOSED = 'TwitterAPI.io states on its homepage that the service was permanently discontinued on December 19, 2026. This result comes from a saved lookup and cannot be loaded again.';
    function sections(source) {
        const data = plain(source);
        if (data.error) return O.wrap([['Provider Access & Errors', 'warning', window.IocSilentPush.errors([data], LABEL) + note(CLOSED)]]);
        const items = posts(data.tweets), id = `twitter|${O.flat(data.query)}|${O.flat(data.collected_at)}`;
        if (!items.length) return [];
        const n = kind => items.filter(p => p.match === kind).length, judged = items.some(p => p.match) || !!data.summary, days = uniq(items.map(p => p.at.slice(0, 10)).filter(Boolean)).sort(), perDay = days.map(d => ({ value: d, label: d.slice(5), count: items.filter(p => p.at.startsWith(d)).length })), page = plain(data.pagination);
        const reported = new Map(); items.forEach(p => p.found.forEach(f => { const key = `${f.type}|${f.value.toLowerCase()}`, one = reported.get(key) || { ...f, posts: new Set() }; one.posts.add(p.id); reported.set(key, one); }));
        return O.wrap([
            ['Overview', 'forum', rows([['Loaded posts', items.length.toLocaleString()], ['With the whole indicator', judged ? n('exact').toLocaleString() : ''], ['Only part of the text', judged ? n('mention').toLocaleString() : ''], ['Accounts', uniq(items.map(p => p.author).filter(Boolean)).length || ''], ['Equal posts joined', plain(data.summary).duplicates || ''], ['Period', days.length ? uniq([days[0], days[days.length - 1]]).join(' to ') : ''], ['Collected by MANTIS', data.collected_at ? O.collected(data) : 'Not recorded']])
                + note('A post that names an indicator is a statement of its author. It is no verified verdict, and several posts are no independent confirmation.')],
            ['Matching Posts & References', 'article', table(id, items)],
            ['Exact IOC Matches versus Textual Mentions', 'manage_search', judged ? O.folded(['Match', 'Posts', 'Meaning'], [['exact', 'The post holds the whole indicator, also when it is written defanged.'], ['mention', 'The searched text is part of a longer name or address, or it is a keyword.'], ['', 'X found the post, but the text does not hold the searched value. It can be in a shortened link.']].filter(([k]) => n(k)), ([k, why]) => `<tr><td>${KIND[k]}</td><td>${n(k)}</td><td class="shx-wide">${why}</td></tr>`, 'kinds') : ''],
            ['Reported Indicators', 'label', reported.size ? O.folded(['Indicator', 'Type', 'Posts'], [...reported.values()].sort((a, b) => b.posts.size - a.posts.size), f => `<tr><td class="shx-wide vtr-mono">${esc(M.defangIoc(f.value))}</td><td>${f.type}</td><td>${f.posts.size}</td></tr>`, 'indicators') + note('Taken from the texts of the posts. Names of news sites and tools can be among them.') : ''],
            ['Publication Timeline', 'timeline', bars('Loaded posts by day', 'day', perDay.slice(-60), {}, 'posts').replace(/data-obs-set=/g, `data-obs-for="${esc(id)}" data-obs-set=`)],
            ['Source Coverage & Limitations', 'schedule', rows([['Collected through', LABEL], ['Original source', 'Posts on X'], ['Search', O.flat(data.query_kind) === 'Top' ? 'Top posts' : 'Latest posts'], ['More posts available', page.has_next_page ? 'Yes' : 'Not stated']]) + note('Only one page of posts was requested, so older posts can exist. MANTIS keeps no profiles, pictures or numbers of followers, and leaves these posts out of AI requests and exports.') + note(CLOSED)]]);
    }
    window.IocTwitter = { sections };
})();

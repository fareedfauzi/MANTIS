/** TweetFeed results: indicators that researchers posted on X. Shared parts are in ioc-observations.js. */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, list, plain, has, count } = window.IocVirusTotal.ui, { note, cell, muted, grid, bars, uniq, time } = O;
    const text = (v, limit = 300) => O.flat(v).replace(/\s+/g, ' ').slice(0, limit), whole = v => Number.isInteger(v) && v >= 0 ? v : null, words = v => uniq((Array.isArray(v) ? v : O.flat(v).split(/[\s,]+/)).map(x => text(x, 80).replace(/^[#@]/, '')).filter(Boolean));
    const seen = v => /^\d{4}-\d\d-\d\d/.test(O.flat(v)) ? O.flat(v).replace(/^(\S{10}) (\d\d:\d\d(:\d\d)?)$/, '$1T$2Z') : '';
    const web = v => { try { const u = new URL(O.flat(v)); return u.protocol === 'https:' && !u.username ? O.cleanUrl(u.href) : ''; } catch { return ''; } };
    const anchor = (url, label) => `<a class="tgm-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`;
    /** The number of a post is its identity. The same post can be given with x.com and twitter.com. */
    function postsOf(r) {
        const found = new Map();
        for (const p of [...list(r.posts), ...list(r.tweets)]) { const m = /^https?:\/\/(?:www\.|mobile\.)?(?:x|twitter)\.com\/(\w{1,15}|i\/web)\/status\/(\d{5,25})/.exec(O.flat(plain(p).url || p)); if (m && !found.has(m[2])) found.set(m[2], { id: m[2], url: `https://x.com/${m[1]}/status/${m[2]}`, by: m[1] === 'i/web' ? '' : m[1] }); }
        return [...found.values()];
    }
    /** Records of the same type and value become one. The backend does the same for new lookups. */
    function read(value) {
        const map = new Map();
        for (const r of list(value).map(plain)) {
            const type = text(r.type, 20).toLowerCase(), ioc = O.flat(r.value).slice(0, 2000), key = `${type}|${type === 'url' ? ioc : ioc.toLowerCase()}`; if (!ioc) continue;
            const one = map.get(key) || { type, value: ioc, first: '', last: '', count: null, users: [], tags: [], posts: [] }, times = [seen(r.first_seen), seen(r.last_seen), one.first, one.last].filter(Boolean).sort(), posts = [...one.posts, ...postsOf(r)];
            Object.assign(one, { first: times[0] || '', last: times[times.length - 1] || '', count: whole(r.count) === null ? one.count : Math.max(one.count || 0, r.count), users: uniq([...one.users, ...words(r.users)]), tags: uniq([...one.tags, ...words(r.tags)]), posts: [...new Map(posts.map(p => [p.id, p])).values()] });
            map.set(key, one);
        }
        return [...map.values()];
    }
    const TYPE = { ip: 'IP address', domain: 'Domain', url: 'URL', md5: 'MD5', sha256: 'SHA-256', sha1: 'SHA-1' };
    function records(id, items) {
        return grid(id, items, { heads: ['Indicator', 'Type', 'First seen', 'Last seen', 'Times posted', 'Tags'], many: 'records', sizes: [10, 25], text: r => [r.value, ...r.tags, ...r.users].join(' '), filters: [{ key: 'type', label: 'Types', of: r => TYPE[r.type] || r.type }, { key: 'tag', label: 'Tags', of: r => r.tags }], sort: { newest: ['Last seen first', (a, b) => b.last.localeCompare(a.last)], oldest: ['First seen first', (a, b) => (a.first || '~').localeCompare(b.first || '~')] },
            row: r => `<tr><td class="shx-wide vtr-mono">${esc(/^(md5|sha)/.test(r.type) ? r.value : M.defangIoc(r.value))}</td><td>${esc(TYPE[r.type] || r.type)}</td><td class="cap-time">${cell(time(r.first))}</td><td class="cap-time">${cell(time(r.last))}</td><td>${r.count ?? muted('Not stated')}</td><td class="shx-wide">${cell(r.tags.join(', '))}</td></tr>` });
    }
    function sections(source) {
        const data = plain(source);
        if (data.error) return O.wrap([['Provider Access & Errors', 'warning', window.IocSilentPush.errors([data], 'TweetFeed')]]);
        const items = read(data.records), archive = plain(data.archive), old = read(archive.records), all = [...items, ...old], campaigns = list(data.campaigns).map(plain).filter(c => text(c.name)), id = `tweetfeed|${O.flat(data.query)}|${O.flat(data.collected_at)}`;
        const external = Array.isArray(data.external) ? data.external.map(plain).map(e => ({ source: text(e.source, 80), url: web(e.reference), label: text(e.label, 120) })) : Object.entries(plain(data.external)).filter(([, v]) => v && has(v)).map(([k, v]) => ({ source: text(k, 80), url: web(plain(v).url || plain(v).link || v), label: '' }));
        const net = typeof data.network === 'string' || Array.isArray(data.network) ? { drop: O.flat(data.network) } : plain(data.network), drop = text(net.drop), range = text(net.range), reg = Object.entries(plain(data.registration)).filter(([, v]) => has(v) && typeof v !== 'object');
        if (!all.length && !campaigns.length && !external.length && !drop) return [];
        const posts = [...new Map(all.flatMap(r => r.posts).map(p => [p.id, p])).values()], users = uniq(all.flatMap(r => r.users)), times = all.flatMap(r => [r.first, r.last]).filter(Boolean).sort(), tags = [...all.reduce((m, r) => { r.tags.forEach(t => m.set(t, (m.get(t) || 0) + 1)); return m; }, new Map())].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
        const NAMES = { registrar: 'Registrar', created: 'Registered on', ns: 'Name servers', ips: 'Addresses', asn: 'AS number', org: 'Organization', status: 'Status', age_days_at_report: 'Age in days at the report', newly_registered: 'New at the report' };
        const events = all.flatMap(r => [[r.first, 'First seen', r], ...(r.last && r.last !== r.first ? [[r.last, 'Last seen', r]] : [])]).filter(([t]) => t).sort(([a], [b]) => b.localeCompare(a));
        return O.wrap([
            ['Overview', 'rss_feed', rows([['Records', items.length.toLocaleString()], ['Older records in the archive', old.length ? `${old.length}${whole(archive.total) > old.length ? ` of ${archive.total}` : ''}` : ''], ['Different posts', posts.length || ''], ['Accounts that reported it', users.length || ''], ['Campaigns', campaigns.length || ''], ['Period', times.length ? uniq([O.day ? O.day(times[0]) : times[0].slice(0, 10), times[times.length - 1].slice(0, 10)]).join(' to ') : ''], ['Collected by MANTIS', data.collected_at ? O.collected(data) : 'Not recorded']])
                + note('Researchers posted this indicator on X. A report is no verified verdict, and several records of one post are no independent confirmation.')],
            ['Reported IOC Records', 'list_alt', records(id, items) + (old.length ? `<h5 class="shx-head">Archive, older than the search window</h5>${records(`${id}|old`, old)}` : '')],
            ['Threat Tags & Classifications', 'label', tags.length ? O.folded(['Tag', 'Records'], tags, ([t, n]) => `<tr><td class="shx-wide">${esc(t)}</td><td>${n}</td></tr>`, 'tags') + note('Tags are hashtags of the posts.') : ''],
            ['Campaign Information', 'campaign', campaigns.length ? O.folded(['Campaign', 'Context', 'Seen'], campaigns, c => `<tr><td class="shx-wide">${esc(text(c.name))}<small>${[text(c.confidence) && `Confidence stated: ${text(c.confidence)}`, text(c.targeted_brand) && `Brand: ${text(c.targeted_brand)}`, text(c.targeted_sector) && `Sector: ${text(c.targeted_sector)}`, ].filter(Boolean).map(esc).concat(text(c.targeted_country) ? `Country: ${M.countries(text(c.targeted_country))}` : []).join(' · ')}</small></td><td class="shx-wide">${cell(text(c.context, 700))}</td><td class="cap-time">${cell(uniq([seen(c.first_seen).slice(0, 10), seen(c.last_seen).slice(0, 10)].filter(Boolean)).join(' to '))}</td></tr>`, 'campaigns') + note('TweetFeed groups posts into campaigns, and an AI model writes the names and descriptions.') : ''],
            ['Original Post References', 'link', posts.length ? O.folded(['Post', 'Account'], posts, p => `<tr><td class="vtr-mono">${anchor(p.url, p.id)}</td><td>${p.by ? `@${esc(p.by)}` : muted('Not stated')}</td></tr>`, 'posts') + note('MANTIS loads nothing from X. A link opens the post in a new tab.') : ''],
            ['Existing Network Context', 'lan', rows([...reg.map(([k, v]) => [NAMES[k] || k, v === true ? 'Yes' : v === false ? 'No' : text(v)]), ['Listed in Spamhaus DROP', drop], ['Owner of the address range', range]]) + (external.length ? `<h5 class="shx-head">Other lists that name it</h5>${O.folded(['List', 'Label', 'Reference'], external, e => `<tr><td class="shx-wide">${cell(e.source)}</td><td>${cell(e.label)}</td><td>${e.url ? anchor(e.url, new URL(e.url).hostname) : muted('None')}</td></tr>`, 'lists')}${note('These lists have their own terms. MANTIS leaves them out of exports.')}` : '')],
            ['Observation Timeline', 'timeline', events.length > 1 ? O.folded(['Time', 'Event', 'Indicator'], events, ([t, what, r]) => `<tr><td class="cap-time">${esc(time(t))}</td><td>${what}</td><td class="shx-wide vtr-mono">${esc(M.defangIoc(r.value))}</td></tr>`, 'events') : ''],
            ['Dataset Freshness & Coverage', 'schedule', rows([['Source', { html: anchor('https://tweetfeed.live/', 'TweetFeed') }], ['Search window', text(data.window, 20) || 'Not stated'], ['Answer cut by the provider', data.truncated === true ? 'Yes. More records exist.' : data.truncated === false ? 'No' : ''], ['License', 'CC0 for its own records']]) + note('TweetFeed documents an update every 15 minutes. A missing indicator proves nothing. MANTIS leaves these records out of AI requests.')]]);
    }
    window.IocTweetFeed = { sections };
})();

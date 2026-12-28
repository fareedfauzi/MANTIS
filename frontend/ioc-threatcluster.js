/**
 * ThreatCluster results: clusters of reports that mention an indicator. Shared parts are in ioc-observations.js.
 * Everything shown is already loaded. Credits are the numbers at the time of the lookup, never the present balance.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, table, list, plain, has, count } = window.IocVirusTotal.ui;
    const { cell, copied, note, muted, time, grid, uniq, wrap, bars } = O;
    const text = (v, limit = 400) => O.flat(v).replace(/\s+/g, ' ').slice(0, limit), names = v => uniq(list(v).map(x => text(x, 200)).filter(Boolean)), number = v => typeof v === 'number' && Number.isFinite(v) ? v : null;
    const plural = (n, one) => count(n, one), day = v => /^\d{4}-\d\d-\d\d/.exec(text(v))?.[0] || '', safe = v => /^(md5|sha\d+)$/.test(v) ? v : M.defangIoc(v);
    /** A web address that can be a link: http or https, no login, no spaces, and a real host name. */
    function link(value) {
        const raw = text(value, 2001);
        try { const u = new URL(raw); return !/^https?:$/.test(u.protocol) || u.username || u.password || /[\s<>"'\\]/.test(raw) || !u.hostname.includes('.') || raw.length > 2000 ? '' : O.cleanUrl(raw); } catch { return ''; }
    }
    const anchor = (url, label) => `<a class="tgm-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`;
    const host = url => { try { return new URL(url).hostname.replace(/^www\./, ''); } catch { return ''; } };
    const TYPE = { ipv4: 'IPv4 address', ipv6: 'IPv6 address', domain: 'Domain', md5: 'MD5 hash', sha1: 'SHA-1 hash', sha256: 'SHA-256 hash' };
    function read(row) {
        const r = plain(row), m = plain(r.match), created = day(r.created_at) && text(r.created_at), published = day(r.published_at) && text(r.published_at), old = day(r.published) && text(r.published);
        return { id: text(r.cluster_id, 100), short: text(r.short_id, 100), title: text(r.title) || 'Untitled cluster', summary: text(r.summary, 700), category: text(r.category), score: number(r.threat_score), urgency: text(r.urgency, 40), articles: number(r.article_count), sources: number(r.source_count),
            created, published, old, date: published || created || old || '', first: text(r.first_seen), last: text(r.last_seen), updated: text(r.updated_at), match: { type: text(m.type, 40), value: text(m.value, 300), confidence: text(m.confidence, 40), context: text(m.context, 200) },
            actors: list(r.actors).map(plain).map(a => ({ name: text(a.name, 200), aliases: names(a.aliases), taxonomy: text(a.taxonomy, 100), id: text(a.id, 100) })).filter(a => a.name), malware: names(r.malware), campaigns: names(r.campaigns), tools: names(r.tools),
            techniques: list(r.techniques).map(plain).map(t => ({ id: text(t.id, 20), name: text(t.name, 200), tactics: names(t.tactics) })).filter(t => t.id), cves: names(r.cves), tags: names(r.tags), relations: list(r.relationships).map(plain).filter(x => text(x.source) && text(x.target)),
            refs: list(r.references).map(plain).map(x => ({ title: text(x.title), publisher: text(x.publisher, 150), url: link(x.url), published: text(x.published) })).filter(x => x.title || x.url), url: link(r.url) };
    }
    /** The same cluster once, by its ID or short ID, as in the backend. Equal titles are no reason. */
    function model(data) {
        const all = list(data.clusters).filter(c => c && typeof c === 'object').map(read), seen = new Map(), items = [];
        for (const c of all) { const key = c.id || c.short; if (key && seen.has(key)) continue; if (key) seen.set(key, c); items.push(c); }
        const s = plain(data.summary), cover = plain(data.coverage), credits = plain(data.credits), legacy = !data.coverage;
        return { items, legacy, duplicates: Math.max(all.length - items.length, number(s.duplicates) || 0), total: number(s.total), days: number(legacy ? data.lookback_days : cover.lookback_days), older: cover.older_matches, capped: cover.capped === true, limit: number(cover.row_limit),
            cost: number(legacy ? data.request_cost : credits.cost), left: number(legacy ? data.credits_remaining : credits.remaining), daily: number(credits.limit), resets: text(credits.resets_at), tier: text(data.tier, 40), scores: items.map(c => c.score).filter(v => v !== null) };
    }
    const window_ = m => m.days ? `The last ${m.days} days` : 'Not stated';
    const olderText = m => m.older === true ? 'Yes. The plan of the key does not show them.' : m.older === false ? 'None' : m.days ? 'Not stated' : '';
    const dates = m => { const all = m.items.map(c => day(c.date)).filter(Boolean).sort(); return all.length ? uniq([all[0], all[all.length - 1]]).join(' to ') : ''; };
    const dateName = m => m.legacy ? 'Date' : m.items.some(c => c.published) ? (m.items.every(c => c.published) ? 'Published' : 'Published or created') : 'Cluster created';
    function overview(data, m) {
        const limits = [m.capped ? `The answer holds as many clusters as the plan or the request allows${m.limit ? ` (${m.limit})` : ''}, so there can be more.` : '', m.legacy && !m.days ? 'The saved lookup does not state how far back it looked.' : !m.days ? 'ThreatCluster did not state how far back it looked. By its documentation it leaves this out on plans with the full history.' : ''].filter(Boolean);
        return rows([['Unique loaded clusters', m.items.length.toLocaleString()], ['Duplicates joined', m.duplicates || ''], ['Total at ThreatCluster', m.total !== null ? m.total.toLocaleString() : 'Not stated'], ['Lookup window', window_(m)], ['Older clusters', olderText(m)], [dateName(m), dates(m)],
            ['Highest threat score', m.scores.length ? String(Math.max(...m.scores)) : ''], ['Plan', m.tier], ['Collected by MANTIS', data.collected_at ? O.collected(data) : 'Not recorded']])
            + limits.map(l => note(esc(l))).join('') + note('ThreatCluster provides provider-reported incident cluster associations. These associations do not independently establish threat actor attribution.') + (m.scores.length ? note('ThreatCluster does not explain the scale of the threat score. It is shown as it was sent and is no confidence of MANTIS.') : '');
    }
    /** Credits at the time of the lookup. The headers count credits of a day, not requests of a minute. */
    function credits(m) {
        if ([m.cost, m.left, m.daily].every(v => v === null)) return '';
        const known = m.daily > 0 && m.left !== null && m.left <= m.daily;
        return rows([['Cost of this lookup', m.cost !== null ? plural(m.cost, 'credit') : ''], ['Credits left after it', m.left !== null ? `${m.left.toLocaleString()}${m.daily ? ` of ${m.daily.toLocaleString()}` : ''}` : ''], ['Credits reset', time(m.resets)]])
            + (known ? `<div class="tcl-meter" role="img" aria-label="${m.left} of ${m.daily} credits left at the time of the lookup"><i style="width:${Math.round(m.left / m.daily * 100)}%"></i></div>` : '') + note('The numbers are from the time of this lookup, not the present balance. Check Access in the settings reads the present numbers.');
    }
    function context(data, m) {
        const kinds = uniq(m.items.map(c => [c.match.type, c.match.value, c.match.confidence].join('\n'))).map(k => k.split('\n')).filter(k => k.some(Boolean)), categories = names(data.categories);
        const type = text(data.entity_type, 40);
        return rows([['Indicator', data.indicator ? { html: `<span class="vtr-mono">${esc(M.defangIoc(text(data.indicator, 300)))}</span>` } : ''], ['Type', TYPE[type] || type], ['Clusters that mention it', `${m.items.length} loaded`], ['Categories', categories.join(', ')]])
            + (kinds.length ? table(['Matched as', 'Value at ThreatCluster', 'Confidence of the extraction', 'Loaded clusters'], kinds.map(([t, v, c]) => `<tr><td>${esc(TYPE[t] || t) || muted('Not stated')}</td><td class="shx-wide vtr-mono">${esc(M.defangIoc(v)) || muted('Not stated')}</td><td>${cell(c)}</td><td>${m.items.filter(x => x.match.type === t && x.match.value === v && x.match.confidence === c).length}</td></tr>`).join('')) : '');
    }
    const refsHtml = refs => refs.map(r => `${r.url ? anchor(r.url, r.title || host(r.url)) : esc(r.title)}${[r.publisher || (r.url && r.title ? host(r.url) : ''), day(r.published)].filter(Boolean).map(v => ` <span class="vtr-muted">${esc(v)}</span>`).join('')}`).join('<br>');
    const relationTable = found => O.folded(['From', 'Relationship', 'To', 'Stated by'], found, r => `<tr><td class="shx-wide">${esc(text(r.source))}</td><td>${esc(text(r.type))}</td><td class="shx-wide">${esc(text(r.target))}</td><td>${esc(text(r.stated_by)) || 'ThreatCluster'}</td></tr>`, 'relationships');
    const detail = c => rows([['Summary', c.summary], ['Cluster ID', copied(c.id || c.short, 'cluster ID'), true], ['Category', c.category], ['Published', time(c.published)], ['Cluster created', time(c.created)], ['Publication or creation', c.old ? `${time(c.old)}. The saved lookup does not record which.` : ''], ['First observed', time(c.first)], ['Last observed', time(c.last)], ['Updated', time(c.updated)],
        ['Why it matched', c.match.context], ['Threat actors', c.actors.map(a => a.name).join(', ')], ['Malware', c.malware.join(', ')], ['Campaigns', c.campaigns.join(', ')], ['Tools', c.tools.join(', ')], ['MITRE ATT&CK', c.techniques.map(t => `${t.id}${t.name ? ` ${t.name}` : ''}`).join(', ')], ['Vulnerabilities', c.cves.join(', ')], ['Tags', c.tags.join(', ')],
        ['Articles in the cluster', c.articles !== null ? `${c.articles.toLocaleString()}. They can repeat the same publication.` : ''], ['Sources at ThreatCluster', c.sources], ['Page at ThreatCluster', c.url ? { html: anchor(c.url, host(c.url)) } : ''], ['References', c.refs.length ? { html: refsHtml(c.refs) } : '']]) + (c.relations.length ? relationTable(c.relations) : '');
    const linksOf = c => [...c.actors.map(a => a.name), ...c.malware, ...c.campaigns, ...c.tools];
    function clusters(id, m) {
        const some = pick => m.items.some(pick), urgent = some(c => c.urgency), related = some(c => linksOf(c).length), sources = some(c => c.sources !== null), late = c => c.date || '';
        const heads = [dateName(m), 'Cluster', 'Threat score', ...(urgent ? ['Urgency'] : []), ...(related ? ['Associations'] : []), sources ? 'Sources' : 'Articles'];
        const perDay = found => { const map = new Map(); found.forEach(c => { const d = day(c.date); if (d) map.set(d, (map.get(d) || 0) + 1); }); return [...map].sort(([a], [b]) => a.localeCompare(b)); };
        const head = (all, chosen) => {
            const days = perDay(all), byMonth = days.length > 31, map = new Map(); days.forEach(([d, n]) => { const k = byMonth ? d.slice(0, 7) : d; map.set(k, (map.get(k) || 0) + n); });
            const none = all.filter(c => !day(c.date)).length;
            return bars(`Loaded clusters by ${byMonth ? 'month' : 'day'}: ${{ Published: 'publication', 'Cluster created': 'creation of the cluster', 'Published or created': 'publication, or creation when no publication is stated', Date: 'publication or creation' }[dateName(m)]}`, 'day', [...map].map(([value, n]) => ({ value, label: byMonth ? value : value.slice(5), count: n })), chosen, 'clusters') + (none && map.size > 1 ? note(`${plural(none, 'cluster')} without a date ${none === 1 ? 'is' : 'are'} not in the chart.`) : '');
        };
        const wide = perDay(m.items).length > 31;
        return grid(id, m.items, { heads, many: 'clusters', always: true, sizes: [10, 25], detail, head, date: c => day(c.date), min: { label: 'Lowest score', of: c => c.score },
            text: c => [c.title, c.summary, c.id, c.short, c.category, ...linksOf(c), ...c.cves, ...c.tags, ...c.techniques.map(t => `${t.id} ${t.name}`)].join(' '),
            filters: [{ key: 'urgency', label: 'Urgencies', of: c => c.urgency || 'Not stated' }, { key: 'day', label: wide ? 'Months' : 'Days', of: c => day(c.date).slice(0, wide ? 7 : 10) || 'No date' }],
            sort: { newest: ['Newest first', (a, b) => late(b).localeCompare(late(a))], oldest: ['Oldest first', (a, b) => (late(a) || '~').localeCompare(late(b) || '~')], score: ['Highest score first', (a, b) => (b.score ?? -Infinity) - (a.score ?? -Infinity)], title: ['Title', (a, b) => a.title.localeCompare(b.title)], articles: ['Most articles first', (a, b) => (b.articles ?? -1) - (a.articles ?? -1)] },
            row: (c, toggle) => { const found = linksOf(c); return `<tr><td class="cap-time">${toggle}${cell(day(c.date))}</td><td class="shx-wide ork-title">${esc(c.title)}<small class="vtr-mono">${esc(c.short || c.id)}</small></td><td class="vtr-mono">${c.score !== null ? esc(String(c.score)) : muted('Not stated')}</td>${urgent ? `<td>${cell(c.urgency)}</td>` : ''}${related ? `<td class="shx-wide">${esc(found.slice(0, 3).join(', ')) || muted('None')}${found.length > 3 ? `<small>and ${found.length - 3} more in the details</small>` : ''}</td>` : ''}<td>${(sources ? c.sources : c.articles) ?? muted('Not stated')}</td></tr>`; } });
    }
    /** Entries belong together only when the name is the same. */
    const tally = (m, pick) => { const map = new Map(); m.items.forEach(c => pick(c).forEach(x => { const key = (x.name || x).toLowerCase(), g = map.get(key) || { name: x.name || x, clusters: new Set(), all: [] }; g.clusters.add(c); g.all.push(x); map.set(key, g); })); return [...map.values()].sort((a, b) => b.clusters.size - a.clusters.size || a.name.localeCompare(b.name)); };
    function actors(m) {
        const found = tally(m, c => c.actors);
        return found.length ? O.folded(['Actor', 'Aliases', 'Taxonomy', 'Loaded clusters'], found, g => `<tr><td class="shx-wide">${esc(g.name)}</td><td class="shx-wide">${esc(uniq(g.all.flatMap(a => a.aliases)).join(', ')) || muted('None')}</td><td>${cell(uniq(g.all.map(a => a.taxonomy)).join(', '))}</td><td>${g.clusters.size}</td></tr>`, 'actors') + note('Reported by ThreatCluster. MANTIS did not verify a connection and does not join actors with similar names.') : '';
    }
    function software(m) {
        return O.folded(['Type', 'Name', 'Loaded clusters'], [['Malware', 'malware'], ['Tool', 'tools'], ['Campaign', 'campaigns']].flatMap(([type, key]) => tally(m, c => c[key]).map(g => ({ ...g, type }))), g => `<tr><td>${g.type}</td><td class="shx-wide">${esc(g.name)}</td><td>${g.clusters.size}</td></tr>`, 'entries');
    }
    function techniques(m) {
        const found = tally(m, c => c.techniques.map(t => ({ ...t, label: t.name, name: t.id }))), cves = tally(m, c => c.cves);
        return (found.length ? O.folded(['Technique', 'Name', 'Tactics', 'Loaded clusters'], found, g => `<tr><td class="vtr-mono">${esc(g.name)}</td><td class="shx-wide">${cell(g.all.map(t => t.label).find(Boolean) || '')}</td><td>${cell(uniq(g.all.flatMap(t => t.tactics)).join(', '))}</td><td>${g.clusters.size}</td></tr>`, 'techniques') : '')
            + (cves.length ? `<h5 class="shx-head">Vulnerabilities</h5>${O.folded(['CVE', 'Loaded clusters'], cves, g => `<tr><td class="vtr-mono">${esc(g.name)}</td><td>${g.clusters.size}</td></tr>`, 'vulnerabilities')}` : '');
    }
    function references(m) {
        const seen = new Map(); m.items.forEach(c => c.refs.forEach(r => { const key = r.url || `${r.title}|${r.publisher}`; if (!seen.has(key)) seen.set(key, r); })); const found = [...seen.values()];
        return (found.length ? O.folded(['Published', 'Publication', 'Publisher'], found, r => `<tr><td class="cap-time">${cell(day(r.published))}</td><td class="shx-wide">${r.url ? anchor(r.url, r.title || host(r.url)) : esc(r.title)}</td><td>${cell(r.publisher || host(r.url))}</td></tr>`, 'publications') + note('Each publication is listed once. Several references to one publication are no independent confirmation.') : '')
            + rows([['Source', { html: anchor('https://threatcluster.io/', 'ThreatCluster') }]]) + note('The terms allow internal use with the own key and need a license for passing data on. They do not mention AI services, so MANTIS leaves these results out of AI requests and exports. The rights to the articles stay with their publishers.');
    }
    function sections(source) {
        const data = plain(source);
        if (data.error) return wrap([['Provider Access & Errors', 'warning', window.IocSilentPush.errors([data], 'ThreatCluster')]]);
        const m = model(data), relations = m.items.flatMap(c => c.relations);
        if (!m.items.length) return [];
        const id = `threatcluster|${text(data.indicator, 300)}|${text(data.collected_at)}`;
        return wrap([['Overview', 'hub', overview(data, m)], ['IOC Match Context', 'manage_search', context(data, m)], ['Matched Threat Clusters', 'article', clusters(id, m)], ['Threat Actor Associations', 'groups', actors(m)], ['Malware & Campaign Associations', 'bug_report', software(m)], ['MITRE ATT&CK & Vulnerability References', 'shield', techniques(m)],
            ['Reported Relationships', 'account_tree', relations.length ? relationTable(relations) : ''], ['Subscription & Credits', 'speed', credits(m)], ['Supporting Intelligence References', 'link', references(m)]]);
    }
    /** Facts below the message of a lookup without clusters: what was searched and what it cost. */
    function stateExtra(source) {
        const data = plain(source), m = model(data);
        if (data.error || !data.indicator) return '';
        const body = rows([['Lookup window', window_(m)], ['Older clusters', olderText(m)], ['Cost of this lookup', m.cost !== null ? plural(m.cost, 'credit') : ''], ['Credits left after it', m.left ?? ''], ['Collected by MANTIS', data.collected_at ? O.collected(data) : '']]);
        return `<div class="vtr" data-ai-withheld>${body}</div>`;
    }
    window.IocThreatCluster = { sections, stateExtra };
})();

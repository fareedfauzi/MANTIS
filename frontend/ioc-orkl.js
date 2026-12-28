/**
 * ORKL CTI results: references to threat reports of other publishers. Shared parts are in ioc-observations.js.
 * Filters, sorting and pages work on the loaded reports. Only Load More sends a request, one for each click. No file, text or picture is loaded.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, more, table, list, plain, has, count } = window.IocVirusTotal.ui;
    const { cell, copied, note, muted, time, grid, uniq, cleanUrl, wrap, bars } = O;
    const text = (v, limit = 500) => O.flat(v && typeof v === 'object' && !Array.isArray(v) ? v.main_name ?? v.name ?? v.title ?? '' : v).replace(/\s+/g, ' ').slice(0, limit);
    const names = v => uniq((Array.isArray(v) ? v : has(v) ? [v] : []).map(x => text(x, 200)).filter(Boolean));
    const MATCH = { structured: 'Listed as an indicator', text: 'Exact mention in the text', actor: 'Name of a mentioned actor', metadata: 'In title, name or reference', phrase: 'Phrase search, not confirmed', keyword: 'Full-text search', unknown: 'Not recorded' };
    const ORDER = Object.keys(MATCH);
    const ABOUT = { structured: 'ORKL lists the indicator with the report.', text: 'MANTIS found the exact indicator in the text that ORKL sent.', actor: 'The search text is the name or an alias of an actor that ORKL connects with the report.', metadata: 'MANTIS found the search text in the title, the name or a reference of the report.',
        phrase: 'ORKL returned the report for the indicator as a phrase. The answer holds no text, so MANTIS could not check where it stands.', keyword: 'ORKL returned the report for this search. It does not state why.', unknown: 'The saved lookup does not say why the report was returned.' };
    const date = v => { const m = /^((?:19|20)\d\d-\d\d-\d\d)(?:[T ](\d\d:\d\d)(?::\d\d(?:\.\d+)?)?(Z|[+-]\d\d:?\d\d)?)?/.exec(text(v)); return m ? m[0] : ''; };

    /** A web address that can be a link: no logins, no spaces, and a real host name. */
    function link(value, own = false) {
        const raw = typeof value === 'string' ? value.trim() : '';
        try {
            const url = new URL(raw);
            if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || /[\s<>"'\\]/.test(raw) || !url.hostname.includes('.') || raw.length > 2000) return '';
            if (own && !(url.protocol === 'https:' && /(^|\.)orkl\.eu$/.test(url.hostname))) return '';
            return cleanUrl(raw);
        } catch { return ''; }
    }
    const original = url => url.replace(/^https?:\/\/web\.archive\.org\/web\/\d+[a-z_]*\/(?=https?:\/\/)/, '');
    const site = url => { try { const host = new URL(original(url)).hostname.replace(/^www\./, ''); return ['web.archive.org', 'orkl.eu'].includes(host) ? '' : host; } catch { return ''; } };
    const anchor = (url, label) => `<a class="tgm-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`;

    function actorOf(v) {
        const a = v && typeof v === 'object' ? v : { main_name: v }, name = text(a.main_name || a.name || a.title, 200), taxonomy = text(a.source_name, 80);
        return name ? { id: text(a.id, 200) || `${name}|${taxonomy}`, name, aliases: names(a.aliases).filter(x => x.toLowerCase() !== name.toLowerCase()), tools: names(a.tools), taxonomy } : null;
    }
    /** A report in the form of the backend, also from a lookup that was saved with the whole answer of ORKL. */
    function read(row, actors) {
        const r = plain(row), old = plain(r.raw), files = plain(r.files), named = names(r.report_names), title = text(r.title) || named[0] || 'Untitled report';
        const refs = uniq([...list(r.references), ...list(r.original_urls), ...list(old.references)].map(v => link(v)).filter(Boolean)), own = [...list(r.threat_actors), ...list(r.actors)].map(actorOf).filter(Boolean);
        own.forEach(a => { if (!actors.has(a.id)) actors.set(a.id, a); });
        const prefix = /^\d{4}-\d\d-\d\d\b/, dated = [title, ...named].find(n => prefix.test(n) && date(n)), known = 'published' in r || 'published_basis' in r;
        return { id: text(r.id, 100), title, generated: r.title_generated === true || (!text(old.title) && !!text(old.llm_title)), named: named.filter(n => n !== title), publisher: text(r.publisher, 200) || text(r.publisher_site, 200) || refs.map(site).find(Boolean) || '', site: text(r.publisher_site, 200) || refs.map(site).find(Boolean) || '',
            authors: names(r.authors), language: text(r.language, 20), published: known ? date(r.published) : dated ? dated.slice(0, 10) : '', basis: known ? text(r.published_basis) : dated ? 'report_name' : '',
            fileCreated: date(r.file_created || r.file_creation_date), added: date(r.added_at || r.created), updated: date(r.updated_at || r.updated), sha1: /^[\da-f]{40}$/i.test(text(r.sha1_hash)) ? text(r.sha1_hash).toLowerCase() : '',
            size: Number.isInteger(r.file_size) && r.file_size > 0 ? r.file_size : 0, refs, files: Object.fromEntries(['pdf', 'text', 'img'].map(k => [k, link(files[k], true)])), sources: names(r.sources), actorIds: uniq([...list(r.actor_ids).map(v => text(v, 200)), ...own.map(a => a.id)]),
            malware: names(r.malware), campaigns: names(r.campaigns), tags: names(r.tags), techniques: names(r.techniques), tlp: /^TLP:[A-Z+]+$/.test(text(r.tlp)) ? text(r.tlp) : '', match: MATCH[r.match] ? r.match : 'unknown', field: text(r.match_field, 60), context: text(r.context, 200), others: names(r.other_ids), found: r.indicators && typeof r.indicators === 'object' ? r.indicators : null };
    }
    // The same rules as _orkl_unique in the backend: one ID or file hash, or the same page together with the same title.
    const titleKey = r => r.title.replace(/^\d{4}-\d\d-\d\d\s*[-:]?\s*/, '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '');
    const pageKey = url => { try { const u = new URL(original(url)), query = u.search.slice(1).split('&').filter(p => p && !/^(utm_|fbclid|gclid|ref=)/.test(p)).join('&'), path = u.pathname.replace(/\/+$/, ''); return path || query ? `${u.hostname.replace(/^www\./, '')}${path}?${query}` : ''; } catch { return ''; } };
    function unique(reports) {
        const out = [], owner = new Map();
        for (const r of reports) {
            const title = titleKey(r), keys = [r.id && `id:${r.id}`, r.sha1 && `sha1:${r.sha1}`, ...r.refs.map(pageKey).filter(p => p && title).map(p => `page:${p}|${title}`)].filter(Boolean), key = keys.find(k => owner.has(k));
            let kept = key && owner.get(key);
            if (!kept) out.push(kept = { ...r });
            else {
                for (const k of ['named', 'authors', 'refs', 'sources', 'actorIds', 'malware', 'campaigns', 'tags', 'techniques']) kept[k] = uniq([...kept[k], ...r[k]]);
                if (r.id && r.id !== kept.id) kept.others = uniq([...kept.others, r.id]);
                if (ORDER.indexOf(r.match) < ORDER.indexOf(kept.match)) Object.assign(kept, { match: r.match, field: r.field, context: r.context });
                for (const k of ['published', 'basis', 'publisher', 'site', 'language', 'sha1', 'added', 'fileCreated']) kept[k] ||= r[k];
            }
            keys.forEach(k => { if (!owner.has(k)) owner.set(k, kept); });
        }
        return out;
    }
    /** Entries of several taxonomies belong together when they have the same name, or when each lists the other name as an alias. */
    function groupActors(entries) {
        const groups = [], low = v => v.toLowerCase(), knows = (a, b) => a.aliases.some(x => low(x) === low(b.name));
        for (const a of entries) {
            const g = groups.find(({ entries: [b] }) => low(a.name) === low(b.name) || knows(a, b) && knows(b, a));
            if (g) g.entries.push(a); else groups.push({ name: a.name, entries: [a] });
        }
        return groups.map(g => ({ ...g, ids: new Set(g.entries.map(a => a.id)), taxonomies: uniq(g.entries.map(a => a.taxonomy).filter(Boolean)), aliases: uniq(g.entries.flatMap(a => [a.name, ...a.aliases])).filter((x, i, all) => low(x) !== low(g.name) && all.findIndex(y => low(y) === low(x)) === i), tools: uniq(g.entries.flatMap(a => a.tools)) }));
    }
    function model(data) {
        const actors = new Map(list(data.actors).map(actorOf).filter(Boolean).map(a => [a.id, a])), single = plain(data.report || (Array.isArray(data.data) ? null : data.data));
        const raw = Array.isArray(data.reports) ? data.reports : Array.isArray(data.data) ? data.data : Object.keys(single).length ? [single] : [], all = raw.filter(r => r && typeof r === 'object').map(r => read(r, actors)), reports = unique(all);
        const used = new Set(reports.flatMap(r => r.actorIds)), groups = groupActors([...actors.values()].filter(a => used.has(a.id)));
        reports.forEach(r => { r.actors = groups.filter(g => r.actorIds.some(id => g.ids.has(id))).map(g => g.name); });
        groups.forEach(g => { g.count = reports.filter(r => r.actors.includes(g.name)).length; });
        return { reports, groups: groups.sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)), duplicates: Math.max(all.length - reports.length, Number(data.summary?.duplicates) || 0) };
    }
    const tally = (reports, of) => { const map = new Map(); reports.forEach(r => [of(r)].flat().filter(Boolean).forEach(v => map.set(v, (map.get(v) || 0) + 1))); return [...map].map(([name, n]) => ({ name, count: n })).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)); };
    const year = r => r.published.slice(0, 4) || 'Unknown date', reportsOf = n => count(n, 'report');

    const MODE = { exact: 'Exact indicator, searched as a phrase', keyword: 'Full-text search' }, KIND = { report_sha1_match: 'File hash of a report', report_detail: 'One report' };
    function overview(data, m) {
        const dates = m.reports.map(r => r.published).filter(Boolean).map(d => d.slice(0, 10)).sort(), p = plain(data.pagination), sites = uniq(m.reports.map(r => r.publisher).filter(Boolean)).length;
        return rows([['Search', text(data.query), true], ['Unique loaded reports', m.reports.length.toLocaleString()], ['Duplicates joined', m.duplicates || ''], ['Publishers', sites || ''], ['Mentioned threat actors', m.groups.length || ''], ['Published', dates.length ? uniq([dates[0], dates[dates.length - 1]]).join(' to ') : m.reports.length ? 'Not known' : ''],
            ['Search mode', MODE[data.mode] || KIND[data.category] || 'Not recorded'], ['Coverage', p.complete === true ? 'All reports of this search' : has(p.limit) ? `The first ${p.limit} that ORKL returned` : ''], ['Collected by MANTIS', data.collected_at ? O.collected(data) : '']])
            + note('ORKL collects threat reports of other publishers. A report that mentions a term is a reference to read. It is no verdict on an indicator and no attribution.') + (p.complete === false ? note('ORKL does not state how many reports it has for a search.') : '');
    }
    function contexts(id, m) {
        const found = ORDER.map(k => [k, m.reports.filter(r => r.match === k).length]).filter(([, n]) => n);
        return table(['Why the report was returned', 'Loaded reports', 'What this means'], found.map(([k, n]) => `<tr><td>${set(id, 'match', MATCH[k])}</td><td>${n}</td><td class="shx-wide">${esc(ABOUT[k])}</td></tr>`).join(''));
    }
    /** A name that filters the table of reports. */
    const set = (id, key, value) => `<button type="button" class="ork-set" data-obs-for="${esc(id)}" data-obs-set="${esc(`${key}=${value}`)}" title="Show only these reports">${esc(value)}</button>`;
    const share = (n, all) => `<span class="ork-bar"><i style="width:${Math.max(3, Math.round(n / all * 100))}%"></i></span> ${n}`;
    function actors(id, m) {
        return grid(`${id}|actors`, m.groups, { heads: ['Actor', 'Taxonomies', 'Loaded reports'], many: 'actors', sizes: [10, 25, 50], text: g => [g.name, ...g.aliases, ...g.taxonomies].join(' '), sort: { n: ['Most reports first', (a, b) => b.count - a.count], name: ['Name', (a, b) => a.name.localeCompare(b.name)] }, always: true,
            detail: g => g.aliases.length || g.tools.length ? rows([['Aliases', g.aliases.join(', ')], ['Tools', g.tools.join(', ')], ['Entries', g.entries.map(a => `${a.name}${a.taxonomy ? ` (${a.taxonomy})` : ''}`).join(', ')]]) : '',
            row: (g, toggle) => `<tr><td class="shx-wide">${toggle}${set(id, 'actor', g.name)}${g.aliases.length ? `<small>${count(g.aliases.length, 'alias').replace('aliass', 'aliases')}</small>` : ''}</td><td>${cell(g.taxonomies.join(', '))}</td><td>${share(g.count, m.reports.length)}</td></tr>` })
            + note('Actors that ORKL connects with the loaded reports. MANTIS did not verify a connection. Entries of several taxonomies are joined only when they have the same name or name each other as an alias.');
    }
    function software(id, m) {
        const part = (title, key, one) => { const found = tally(m.reports, r => r[key]); return found.length ? `<h5 class="shx-head">${title}</h5>${O.folded([one, 'Loaded reports'], found, g => `<tr><td class="shx-wide">${esc(g.name)}</td><td>${g.count}</td></tr>`, 'entries')}` : ''; };
        return part('Malware', 'malware', 'Name') + part('Campaigns', 'campaigns', 'Name') + part('MITRE ATT&amp;CK', 'techniques', 'Technique') + part('Tags', 'tags', 'Tag');
    }
    function publishers(id, m) {
        const found = tally(m.reports, r => r.publisher), none = m.reports.length - m.reports.filter(r => r.publisher).length;
        return found.length ? grid(`${id}|publishers`, found.map(g => ({ ...g, site: m.reports.find(r => r.publisher === g.name).site })), { heads: ['Publisher', 'Loaded reports'], many: 'publishers', sizes: [10, 25, 50], text: g => g.name, sort: { n: ['Most reports first', (a, b) => b.count - a.count], name: ['Name', (a, b) => a.name.localeCompare(b.name)] },
            row: g => `<tr><td class="shx-wide">${set(id, 'publisher', g.name)}${g.site && g.site !== g.name ? `<small class="vtr-mono">${esc(g.site)}</small>` : ''}</td><td>${share(g.count, m.reports.length)}</td></tr>` })
            + note(`The web site of the first reference. ORKL names no publisher, and a site can also host reports of others.${none ? ` ${reportsOf(none)} ${none === 1 ? 'has' : 'have'} no reference.` : ''}`) : '';
    }
    const size = n => n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`;
    function detail(r, m) {
        const refs = [...r.refs.map((u, i) => anchor(u, r.refs.length > 1 ? `${site(u) || 'Reference'} (${i + 1})` : site(u) || 'Original publication')), r.files.pdf && anchor(r.files.pdf, 'PDF at ORKL'), r.files.text && anchor(r.files.text, 'Text at ORKL'), r.files.img && anchor(r.files.img, 'Preview picture at ORKL')].filter(Boolean);
        return rows([['Why it was returned', `${MATCH[r.match]}${r.field ? `: ${r.field}` : ''}`], ['Published', r.published ? `${r.published.slice(0, 10)}${r.basis === 'report_name' ? ', from the name of the report' : ''}` : 'Not known'], ['Publisher', r.publisher], ['Authors', r.authors.join(', ')], ['Language', r.language], ['Other names', r.named.join(', ')], ['Title', r.generated ? 'Written by a language model of ORKL' : ''],
            ['Added to ORKL', time(r.added)], ['Changed at ORKL', time(r.updated)], ['Date of the file', r.fileCreated ? `${time(r.fileCreated)}. This is not the publication date.` : ''], ['TLP', r.tlp], ['Mentioned actors', r.actors.join(', ')], ['Malware', r.malware.join(', ')], ['Campaigns', r.campaigns.join(', ')], ['Collected from', r.sources.join(', ')], ['File size', r.size ? size(r.size) : ''],
            ['Report ID', copied(r.id, 'report ID'), true], ['SHA-1 of the report file', copied(r.sha1, 'SHA-1'), true], ['Further IDs of this report', r.others.join(', '), true], ['References', refs.length ? { html: refs.join('<br>') } : 'None']])
            + (r.context ? note(`Around the match: <q>${esc(r.context)}</q>`) : '')
            + (r.actors.length || r.malware.length || r.campaigns.length ? note('ORKL connected these names with the report. No analyst checked this in MANTIS.') : '') + extracted(r);
    }
    /** Indicators that ORKL extracted from the text of a report. Prepared with synthetic answers: no lookup loads them yet. */
    function extracted(r) {
        if (!r.found) return '';
        const items = list(r.found.items).map(plain).filter(i => text(i.value)), kinds = tally(items, i => text(i.type) || 'Not stated');
        if (r.found.analysed === false) return `<h5 class="shx-head">Extracted indicators</h5>${note('ORKL has not analysed this report yet, so it is unknown whether it holds indicators.')}`;
        return `<h5 class="shx-head">Extracted indicators ${M.badge('neutral', 'Extracted by machine', 'No analyst confirmed these values')}</h5>${items.length ? rows([['Extracted values', (Number(r.found.total) || items.length).toLocaleString()], ['By type', kinds.map(k => `${k.name} ${k.count}`).join(', ')]])
            + note('A program of ORKL found these values in the text. They can be victims, harmless services or examples. Notes name well-known values and never mean that a value is harmless.')
            + grid(`orkl|found|${r.id}`, items, { heads: ['Type', 'Value', 'Mentions', 'In reports', 'Notes of ORKL'], many: 'values', sizes: [10, 25, 50], text: i => [i.type, i.value, ...names(i.notes)].map(v => text(v)).join(' '), filters: [{ key: 'type', label: 'Types', of: i => text(i.type) || 'Not stated' }, { key: 'note', label: 'Notes', of: i => names(i.notes).length ? 'With a note' : 'Without a note' }], sort: { mentions: ['Most mentions first', (a, b) => (b.mentions || 0) - (a.mentions || 0)], value: ['Value', (a, b) => text(a.value).localeCompare(text(b.value))] },
                row: i => `<tr><td>${cell(text(i.type))}</td><td class="shx-wide vtr-mono">${esc(M.defangIoc(text(i.value)))} ${window.IocVirusTotal.ui.copyBtn(M.defangIoc(text(i.value)), 'defanged value')}</td><td>${cell(text(i.mentions))}</td><td>${cell(text(i.reports))}</td><td>${cell(names(i.notes).join(', '))}</td></tr>` }) : note('ORKL found no indicators in this report.')}`;
    }
    function reports(id, m) {
        const by = pick => (a, b) => pick(a).localeCompare(pick(b), undefined, { numeric: true }), exact = r => MATCH[r.match];
        return grid(id, m.reports, { heads: ['Published', 'Report', 'Publisher', 'Mentioned actors', 'Match', 'Source'], many: 'reports', always: true, sizes: [10, 25, 50], detail: r => detail(r, m), text: r => [r.title, ...r.named, r.publisher, ...r.actors, ...r.authors, ...r.malware, ...r.campaigns, ...r.tags].join(' '),
            head: (all, chosen) => bars('Loaded reports by year of publication', 'year', tally(all.filter(r => r.published), year).sort((a, b) => a.name.localeCompare(b.name)).map(g => ({ value: g.name, label: g.name, count: g.count })), chosen, 'reports') + (all.some(r => r.published) && all.some(r => !r.published) ? note(`${reportsOf(all.filter(r => !r.published).length)} without a known publication date ${all.filter(r => !r.published).length === 1 ? 'is' : 'are'} not in the chart.`) : ''),
            filters: [{ key: 'publisher', label: 'Publishers', of: r => r.publisher || 'No reference' }, { key: 'year', label: 'Years', of: year }, { key: 'actor', label: 'Actors', of: r => r.actors.length ? r.actors : 'None mentioned' }, { key: 'match', label: 'Matches', of: exact }],
            sort: { newest: ['Newest first', (a, b) => (b.published || '').localeCompare(a.published || '')], oldest: ['Oldest first', (a, b) => (a.published || '~').localeCompare(b.published || '~')], title: ['Title', by(r => r.title)], publisher: ['Publisher', by(r => r.publisher || '~')] },
            row: (r, toggle) => `<tr><td class="cap-time">${toggle}${cell(r.published.slice(0, 10))}</td><td class="shx-wide ork-title">${esc(r.title)}</td><td>${cell(r.publisher)}</td><td>${r.actors.length ? `${esc(r.actors.slice(0, 2).join(', '))}${r.actors.length > 2 ? `<small>and ${r.actors.length - 2} more in the details</small>` : ''}` : muted('None')}</td><td>${esc(MATCH[r.match])}</td><td>${r.refs.length ? `${anchor(r.refs[0], 'Original')}${r.refs.length > 1 ? `<small>and ${r.refs.length - 1} more</small>` : ''}` : muted('None')}</td></tr>` });
    }
    const running = new Set(), problems = new Map(), known = new Map();
    function moreButton(id, data) {
        const p = plain(data.pagination), old = p.next_offset, next = p.next_limit || (Number.isInteger(old) && !('complete' in p) ? Math.min(200, old + (Number(p.limit) || 20)) : 0), busy = running.has(id);
        // An older lookup of an indicator does not say how it was searched, so more reports could be unrelated ones.
        if (!next || !text(data.query) || !data.mode && !data.reports && !data.data) return '';
        if (!data.mode && 'total' in data) return note('This saved lookup does not record how its reports were selected, so no more can be added. Search again to load more.');
        known.set(id, { data, next });
        return `${problems.has(id) ? window.IocSilentPush.errors([problems.get(id)], 'ORKL CTI') : ''}<div class="ghx-actions ork-more"><button type="button" class="sigma-btn-secondary hd-small" data-ork-more="${esc(id)}"${busy ? ' disabled' : ''}>${busy ? '' : `${M.icon('download')} `}Load More</button><span class="vtr-muted" role="status">${busy ? 'Loading...' : `Asks ORKL again for up to ${next} reports. 1 request.`}</span></div>`;
    }
    const sources = () => rows([['Library', { html: anchor('https://orkl.eu/', 'orkl.eu') }]]) + note('ORKL states no terms for the reports. The rights stay with the publishers, so MANTIS keeps only the description of a report and leaves it out of AI requests and exports.');

    const flatId = data => `orkl|${text(data.mode) || text(data.category)}|${cleanUrl(text(data.query)) || text(data.report?.id)}|${text(data.collected_at)}`;
    function bodies(data, id) {
        const m = model(data);
        if (!m.reports.length) return [];
        const told = m.reports.some(r => r.match !== 'unknown') || !!data.query;
        return [['Overview', 'public', overview(data, m)], ['IOC Match Context', 'manage_search', told && (data.mode === 'exact' || uniq(m.reports.map(r => r.match)).length > 1) ? contexts(id, m) : ''], ['Matched Intelligence Reports', 'article', reports(id, m) + moreButton(id, data)],
            ['Threat Actor Associations', 'groups', m.groups.length ? actors(id, m) : ''], ['Malware & Campaign Associations', 'bug_report', software(id, m)], ['Report Publishers', 'newspaper', publishers(id, m)], ['Source References', 'link', sources()]];
    }
    function profile(data) {
        const raw = plain(data.threat_actor || data.data), a = actorOf(raw), linked = list(raw.linked_reports).map(r => typeof r === 'string' ? { title: text(r), refs: [], published: '' } : read(r, new Map()));
        return !a ? [] : wrap([['Threat Actor Profile', 'groups', rows([['Name', a.name], ['Taxonomy', a.taxonomy], ['Aliases', a.aliases.join(', ')], ['Tools', a.tools.join(', ')], ['Entry ID', copied(text(raw.id), 'entry ID'), true], ['Collected by MANTIS', data.collected_at ? O.collected(data) : '']]) + note('One entry of a taxonomy that ORKL collects. It is no attribution.')],
            ['Reports of This Actor', 'article', grid(`orkl|actor|${a.id}`, linked, { heads: ['Published', 'Report', 'Source'], many: 'reports', sizes: [10, 25, 50], text: r => r.title, sort: { newest: ['Newest first', (x, y) => y.published.localeCompare(x.published)] }, row: r => `<tr><td class="shx-time">${cell(r.published.slice(0, 10))}</td><td class="shx-wide">${esc(r.title)}</td><td>${r.refs.length ? anchor(r.refs[0], 'Original') : muted('None')}</td></tr>` })], ['Source References', 'link', sources()]]);
    }
    function sections(source) {
        const data = plain(source);
        if (data.error) return wrap([['Provider Access & Errors', 'warning', window.IocSilentPush.errors([data], 'ORKL CTI')]]);
        if (data.threat_actor || data.category === 'threat_actor_profile') return profile(data);
        const id = flatId(data);
        return wrap(bodies(data, id).map(([title, icon, body]) => [title, icon, body && `<div data-ork="${esc(`${id}|${title}`)}">${body}</div>`]));
    }
    document.addEventListener('click', async event => {
        const id = event.target.closest?.('[data-ork-more]')?.dataset.orkMore, job = known.get(id);
        if (!job || running.has(id)) return;
        const redraw = () => bodies(job.data, id).forEach(([title, , body]) => document.querySelectorAll('[data-ork]').forEach(box => { if (box.dataset.ork === `${id}|${title}`) box.innerHTML = body; }));
        running.add(id); problems.delete(id); redraw();
        let answer;
        try {
            const response = await fetch(`${API_BASE}/api/orkl/search`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ query: text(job.data.query), mode: job.data.mode || 'keyword', limit: job.next }) });
            answer = await response.json();
            if (!response.ok) answer = { error: `ORKL CTI reports could not be loaded. ${typeof answer.detail === 'string' ? answer.detail : ''}`.trim() };
        } catch { answer = { error: 'ORKL CTI reports could not be loaded, because MANTIS did not answer.' }; }
        running.delete(id);
        if (answer.error) problems.set(id, answer);
        else {
            // Reports that were already loaded stay, also when ORKL no longer returns them.
            const had = [...list(job.data.reports || job.data.data)], actors = [...list(job.data.actors), ...list(answer.actors)];
            Object.assign(job.data, { ...answer, reports: [...list(answer.reports), ...had], actors: [...new Map(actors.map(a => [a.id, a])).values()] });
            delete job.data.data;
            job.data.reports = trimmed(job.data);
        }
        redraw();
    });
    /** The joined list without reports that are there twice by ID. */
    const trimmed = data => { const seen = new Set(); return list(data.reports).filter(r => { const key = r?.id; if (!key) return true; if (seen.has(key)) return false; seen.add(key); return true; }); };
    window.IocOrkl = { sections, model };
})();

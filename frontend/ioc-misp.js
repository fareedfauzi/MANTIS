/**
 * Results of the MISP instance of the analyst. Shared parts are in ioc-observations.js.
 * Everything shown is already loaded. Only Check Access in the settings sends a request, one for each click.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, more, table, list, plain, has, count } = window.IocVirusTotal.ui;
    const { cell, copied, note, muted, time, grid, uniq, wrap, bars, folded } = O;
    const text = (v, limit = 400) => O.flat(v).replace(/\s+/g, ' ').slice(0, limit), names = v => uniq(list(v).map(x => text(x, 250)).filter(Boolean)), day = v => /^\d{4}-\d\d-\d\d/.exec(text(v))?.[0] || '';
    const flag = v => ({ true: true, 1: true, false: false, 0: false })[String(v).toLowerCase()] ?? null, yes = v => v === true ? 'Yes' : v === false ? 'No' : 'Not stated';
    const LEVEL = { 1: 'High', 2: 'Medium', 3: 'Low', 4: 'Undefined' }, ANALYSIS = { 0: 'Initial', 1: 'Ongoing', 2: 'Complete' }, MATCH = { direct: 'Whole value', component: 'Part of a compound value', unknown: 'Not recorded' };
    const SHARE = { 0: 'Your organization only', 1: 'This community only', 2: 'Connected communities', 3: 'All communities', 4: 'Sharing group', 5: 'Inherits from the event' };
    const mapped = (map, v) => has(v) && v !== '' ? map[v] || `Unknown value ${text(v, 20)}` : 'Not stated';
    const SIGHT = [['positive', 'Positive'], ['false_positive', 'False positive'], ['expiration', 'Expiration'], ['unknown', 'Unknown type']];
    /** Hashes stay as they are. Everything else that could be opened is defanged. */
    const safe = v => /^[\da-f]{32,128}$/i.test(v) ? v : M.defangIoc(v);
    function limits(v) {
        const r = plain(v), level = Number.isInteger(r.distribution) ? r.distribution : null;
        return { level, share: level === null ? 'Unknown' : level === 4 ? r.sharing_group ? `Sharing group: ${text(r.sharing_group, 150)}` : 'Sharing group' : SHARE[level], stated: Number.isInteger(r.stated) ? SHARE[r.stated] : '', tlp: text(r.tlp, 40), pap: text(r.pap, 40) };
    }
    const marking = l => [l.tlp || 'No TLP label', l.pap].filter(Boolean).join(', ');
    /** An attribute, also from a lookup that was saved before types of sightings and restrictions were kept. */
    function attribute(row) {
        const a = plain(row), s = plain(a.sightings), old = typeof a.sightings === 'number' ? a.sightings : 0, type = text(a.type, 60);
        return { id: text(a.id, 20), uuid: text(a.uuid, 60), event: text(a.event_id, 20), info: text(a.event_info, 300), type, category: text(a.category, 80), value: /^(url|uri|link)$/i.test(type) ? O.cleanUrl(a.value) : text(a.value, 2000), match: MATCH[a.match] ? a.match : a.is_exact_match === true ? 'direct' : 'unknown', ids: flag(a.to_ids), comment: text(a.comment, 500), object: text(a.object_id, 20),
            first: text(a.first_seen), last: text(a.last_seen), modified: text(a.modified), tags: names(a.tags), clusters: list(a.clusters || a.galaxies).map(cluster).filter(c => c.name), decay: list(a.decay).map(plain), sight: Object.fromEntries(SIGHT.map(([k]) => [k, Number(s[k]) || 0])), unclassified: old, seen: [text(s.first), text(s.last)], limits: limits(a.restrictions) };
    }
    const kindOf = g => /threat-actor|intrusion-set|activity-group|360net|sigma-actor|surveillance-vendor/i.test(g) ? 'actor' : /attack-pattern|att&ck/i.test(g) ? 'technique' : /campaign/i.test(g) ? 'campaign' : /malpedia|malware|ransomware|\brat\b|banker|botnet|stealer|backdoor|cryptominer|android|exploit-kit|\btds\b/i.test(g) ? 'malware' : /\btool/i.test(g) ? 'tool' : 'other';
    function cluster(row) { const c = plain(row), galaxy = text(c.galaxy || c.type, 80); return { name: text(c.name, 200), galaxy, kind: text(c.kind, 20) || kindOf(galaxy), id: text(c.id, 20) || (/\bT\d{4}(\.\d{3})?\b/.exec(text(c.name)) || [''])[0], aliases: names(c.aliases) }; }
    function event(row) {
        const e = plain(row), n = v => Number.isInteger(v) ? v : null;
        return { id: text(e.id, 20), uuid: text(e.uuid, 60), info: text(e.info) || 'Untitled event', date: text(e.date), org: text(e.org, 150), level: mapped(LEVEL, e.threat_level ?? e.threat_level_id), analysis: mapped(ANALYSIS, e.analysis), published: flag(e.published), publishedAt: text(e.published_at), modified: text(e.modified), tags: names(e.tags), clusters: list(e.clusters || e.galaxies).map(cluster).filter(c => c.name),
            attributes: n(e.attribute_count), objects: list(e.objects).map(plain), objectCount: n(e.object_count), refs: names(e.references).filter(u => /^https?:\/\/[^\s<>"'@]+$/i.test(u)).map(O.cleanUrl), others: list(e.other_attributes || e.related_attributes).map(plain).map(a => ({ type: text(a.type, 60), value: /^(url|uri|link)$/i.test(text(a.type)) ? O.cleanUrl(a.value) : text(a.value, 300), ids: flag(a.to_ids) })).filter(a => a.value), limits: limits(e.restrictions) };
    }
    const unique = items => { const seen = new Set(); return items.filter(x => { const key = x.uuid || x.id; if (!key) return true; if (seen.has(key)) return false; seen.add(key); return true; }); };
    function model(data) {
        const attrs = unique(list(data.attributes).filter(a => a && typeof a === 'object').map(attribute)), events = unique(list(data.events).filter(e => e && typeof e === 'object').map(event)), legacy = !data.coverage, w = data.warninglists;
        const warn = Array.isArray(w) ? { status: w.length ? 'match' : 'unknown', lists: w.map(plain) } : { status: text(plain(w).status) || 'unknown', lists: list(plain(w).lists).map(plain) };
        // The event of an attribute whose own record could not be loaded.
        const named = new Map(events.map(e => [e.id, e])), missing = uniq(attrs.map(a => a.event)).filter(id => id && !named.has(id));
        const clusters = new Map();
        for (const [found, event] of [...events.map(e => [e.clusters, e.id]), ...attrs.map(a => [a.clusters, a.event])]) for (const c of found) {
            const key = `${c.galaxy}|${c.name}`.toLowerCase(), g = clusters.get(key) || { ...c, events: new Set() };
            g.aliases = uniq([...g.aliases, ...c.aliases]); g.events.add(event); clusters.set(key, g);
        }
        return { attrs, events, legacy, warn, named, missing, clusters: [...clusters.values()].sort((a, b) => b.events.size - a.events.size || a.name.localeCompare(b.name)), cover: plain(data.coverage), sight: Object.fromEntries(SIGHT.map(([k]) => [k, attrs.reduce((n, a) => n + a.sight[k], 0)])), unclassified: attrs.reduce((n, a) => n + a.unclassified, 0) };
    }
    const range = values => { const all = values.map(day).filter(Boolean).sort(); return all.length ? uniq([all[0], all[all.length - 1]]).join(' to ') : ''; };
    function overview(data, m) {
        const n = kind => m.attrs.filter(a => a.match === kind).length, c = m.cover, gaps = [c.capped ? `MISP returned as many attributes as the request allows (${c.limit}), so there can be more.` : '', c.omitted ? `${count(c.omitted, 'record')} with a stricter sharing level ${c.omitted === 1 ? 'was' : 'were'} left out, because the key of the server was used.` : '',
            c.other_values ? `${count(c.other_values, 'attribute')} with another value ${c.other_values === 1 ? 'was' : 'were'} returned by the search and left out.` : '', data.event_error ? `The events could not be loaded, so their context is missing. ${text(data.event_error)}` : c.events_complete === false ? 'Not every event of the attributes was loaded.' : ''].filter(Boolean);
        return rows([['Matching attributes', m.attrs.length.toLocaleString()], ['Whole value', n('direct') || ''], ['Part of a compound value', n('component') || ''], ['Events', (m.events.length || uniq(m.attrs.map(a => a.event)).length).toLocaleString()], ['Flagged for detection', m.attrs.some(a => a.ids !== null) ? m.attrs.filter(a => a.ids).length.toLocaleString() : ''], ['Galaxy clusters', m.clusters.length || ''], ['Dates of the events', range(m.events.map(e => e.date))],
            ['Instance', text(data.instance, 200)], ['Collected by MANTIS', data.collected_at ? O.collected(data) : 'Not recorded']])
            + gaps.map(g => note(esc(g))).join('') + note('MISP returns what other analysts recorded in events of your instance. The flag to_ids means that a value may be exported to detection systems. It is no verdict.');
    }
    function restrictions(m) {
        const all = [...m.events.map(e => ({ of: `Event ${e.id}`, ...e.limits })), ...m.attrs.map(a => ({ of: `Attribute ${a.id}`, ...a.limits }))], groups = new Map();
        all.forEach(l => { const key = [l.share, l.tlp, l.pap].join('|'), g = groups.get(key) || { ...l, events: 0, attrs: 0 }; g[l.of.startsWith('Event') ? 'events' : 'attrs'] += 1; groups.set(key, g); });
        return table(['Shared with', 'TLP', 'PAP', 'Events', 'Attributes'], [...groups.values()].sort((a, b) => (a.level ?? -1) - (b.level ?? -1)).map(g => `<tr><td class="shx-wide">${g.level === null ? muted('Unknown, treated as restricted') : esc(g.share)}</td><td>${esc(g.tlp) || muted('No label')}</td><td>${esc(g.pap) || muted('No label')}</td><td>${g.events}</td><td>${g.attrs}</td></tr>`).join(''))
            + note('An attribute is never shared more widely than its event. MANTIS does not check membership in a sharing group. Whatever the label says, MANTIS leaves results of MISP out of AI requests and exports.');
    }
    function warnings(m) {
        const { status, lists } = m.warn;
        if (status !== 'match') return note(status === 'no_match' ? 'MISP compared the matching attributes with its warning lists and named no hit.' : 'MISP did not say whether a warning list contains this indicator. This is unknown, not a negative result.');
        return table(['Warning list', 'Category', 'Matched entry'], lists.map(w => `<tr><td class="shx-wide">${esc(text(w.name || w.description, 200))}${w.description && w.description !== w.name ? `<small>${esc(text(w.description, 300))}</small>` : ''}</td><td>${cell(text(w.category, 60).replace(/_/g, ' '))}</td><td class="shx-wide vtr-mono">${cell(safe(text(w.matched, 200)))}</td></tr>`).join(''))
            + note('Warning lists name values that often cause false positives, such as public DNS servers. A hit is a reason to look closer and no proof that the indicator is harmless.');
    }
    function sightings(m) {
        const total = SIGHT.reduce((n, [k]) => n + m.sight[k], 0);
        if (!total) return m.unclassified ? rows([['Sightings of unknown type', m.unclassified.toLocaleString()]]) + note('The saved lookup does not say how many of them were positive.') : '';
        return table(['Type', 'Sightings'], SIGHT.filter(([k]) => m.sight[k]).map(([k, label]) => `<tr><td>${label}</td><td><span class="ork-bar"><i style="width:${Math.max(3, Math.round(m.sight[k] / total * 100))}%"></i></span> ${m.sight[k].toLocaleString()}</td></tr>`).join(''))
            + (m.attrs.some(a => a.seen[1]) ? rows([['Positive sightings', range(m.attrs.flatMap(a => a.seen))]]) : '') + note('A false positive sighting speaks against the value, and an expiration says that it is no longer of use. Neither counts as a confirmation.');
    }
    const sightText = a => a.unclassified ? `${a.unclassified} of unknown type` : SIGHT.filter(([k]) => a.sight[k]).map(([k, label]) => `${a.sight[k]} ${label.toLowerCase()}`).join(', ');
    const byDate = pick => ({ newest: ['Newest first', (a, b) => pick(b).localeCompare(pick(a))], oldest: ['Oldest first', (a, b) => (pick(a) || '~').localeCompare(pick(b) || '~')] });
    const relevant = tags => tags.filter(t => !/^(tlp|pap|misp-galaxy):/i.test(t));
    const eventDetail = e => rows([['Event ID', e.id], ['UUID', copied(e.uuid, 'event UUID'), true], ['Organization', e.org], ['Published', e.published === false ? 'Not published' : e.publishedAt ? time(e.publishedAt) : yes(e.published)], ['Changed', time(e.modified)], ['Shared with', e.limits.share], ['Marking', marking(e.limits)], ['Galaxy clusters', e.clusters.map(c => c.name).join(', ')], ['Tags', relevant(e.tags).join(', ')], ['Objects', e.objects.length ? uniq(e.objects.map(o => text(o.name))).join(', ') : ''],
        ['References', e.refs.length ? { html: e.refs.map(u => `<a class="tgm-link" href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(M.defangIoc(u).slice(0, 160))}</a>`).join('<br>') } : '']])
        + (e.others.length ? more(`${count(e.others.length, 'other attribute')} of this event`, folded(['Type', 'Value', 'Detection'], e.others, a => `<tr><td>${esc(a.type)}</td><td class="shx-wide vtr-mono">${esc(safe(a.value))}</td><td>${yes(a.ids)}</td></tr>`, 'attributes') + note('They are in the same event. This alone is no relationship with the indicator. Names, mail addresses, texts and attachments are not listed.')) : '');
    function events(id, m) {
        const share = e => e.limits.level === null ? 'Unknown' : SHARE[e.limits.level];
        return grid(`${id}|events`, m.events, { heads: ['Date', 'Event and organization', 'Threat level and analysis', 'Sharing', 'Attributes and objects'], many: 'events', always: true, sizes: [10, 25], detail: eventDetail, text: e => [e.info, e.id, e.uuid, e.org, ...e.tags, ...e.clusters.map(c => c.name)].join(' '),
            head: (all, chosen) => { const years = new Map(); all.forEach(e => { const y = day(e.date).slice(0, 7); if (y) years.set(y, (years.get(y) || 0) + 1); }); return bars('Loaded events by month of the event date', 'month', [...years].sort(([a], [b]) => a.localeCompare(b)).slice(-36).map(([value, n]) => ({ value, label: value, count: n })), chosen, 'events'); },
            filters: [{ key: 'level', label: 'Threat levels', of: e => e.level }, { key: 'analysis', label: 'Analysis states', of: e => e.analysis }, { key: 'share', label: 'Sharing levels', of: share }, { key: 'tlp', label: 'TLP labels', of: e => e.limits.tlp || 'No TLP label' }, { key: 'published', label: 'Publication states', of: e => e.published === null ? 'Not stated' : e.published ? 'Published' : 'Not published' }, { key: 'month', label: 'Months', of: e => day(e.date).slice(0, 7) || 'No date' }],
            sort: { ...byDate(e => day(e.date)), title: ['Title', (a, b) => a.info.localeCompare(b.info)], org: ['Organization', (a, b) => (a.org || '~').localeCompare(b.org || '~')] },
            row: (e, toggle) => `<tr><td class="cap-time">${toggle}${cell(day(e.date))}</td><td class="shx-wide ork-title">${esc(e.info)}<small>${esc([`Event ${e.id}`, e.org].filter(Boolean).join(', '))}</small></td><td>${esc(e.level)}<small>Analysis: ${esc(e.analysis.toLowerCase())}</small></td><td class="mis-words">${e.limits.level === null ? muted('Unknown') : esc(share(e))}<small>${esc(marking(e.limits))}</small></td><td>${e.attributes ?? muted('Not stated')}${e.objectCount ? `<small>${count(e.objectCount, 'object')}</small>` : ''}</td></tr>` })
            + (m.missing.length ? note(`No details of ${count(m.missing.length, 'event')}: ${esc(m.missing.slice(0, 20).join(', '))}.`) : '') + note('The threat level belongs to the whole event and is no statement about this indicator.');
    }
    const attrDetail = (a, m) => rows([['Value', { html: `<span class="vtr-mono">${esc(safe(a.value))}</span>` }], ['Comment', a.comment], ['Attribute ID', a.id], ['UUID', copied(a.uuid, 'attribute UUID'), true], ['Event', [a.event, m.named.get(a.event)?.info || a.info].filter(Boolean).join(', ')], ['Part of an object', a.object ? `Yes, object ${a.object}` : ''], ['First seen', time(a.first)], ['Last seen', time(a.last)], ['Changed', time(a.modified)], ['Own sharing level', a.limits.stated], ['Shared with', a.limits.share], ['Marking', marking(a.limits)],
        ['Tags', relevant(a.tags).join(', ')], ['Decay score', a.decay.map(d => `${has(d.score) ? d.score : 'Not stated'}${d.model ? ` by ${text(d.model, 100)}` : ''}${d.decayed === true ? ', decayed' : ''}`).join('; ')]]);
    function attributes(id, m) {
        return grid(`${id}|attributes`, m.attrs, { heads: ['Type and category', 'Value', 'Match and detection', 'Sightings', 'Event and dates'], many: 'attributes', always: true, detail: a => attrDetail(a, m), text: a => [a.type, a.value, a.category, a.comment, a.info, a.event, ...a.tags].join(' '),
            filters: [{ key: 'type', label: 'Types', of: a => a.type || 'Not stated' }, { key: 'category', label: 'Categories', of: a => a.category || 'Not stated' }, { key: 'match', label: 'Matches', of: a => MATCH[a.match] }, { key: 'ids', label: 'Detection flags', of: a => yes(a.ids) }],
            sort: { newest: ['Last seen first', (a, b) => (b.last || b.modified).localeCompare(a.last || a.modified)], type: ['Type', (a, b) => a.type.localeCompare(b.type)], event: ['Event', (a, b) => Number(b.event) - Number(a.event)] },
            row: (a, toggle) => `<tr><td class="cap-time">${toggle}${esc(a.type)}<small>${esc(a.category) || 'No category'}</small></td><td class="shx-wide vtr-mono">${esc(safe(a.value))}</td><td>${MATCH[a.match]}<small>Detection: ${yes(a.ids).toLowerCase()}</small></td><td>${esc(sightText(a)) || muted('None sent')}</td><td>${cell(a.event)}<small>${a.first || a.last ? `Seen ${esc(day(a.first)) || 'not stated'} to ${esc(day(a.last)) || 'not stated'}` : 'No dates of sightings'}</small></td></tr>` });
    }
    function objects(m) {
        const found = m.events.flatMap(e => e.objects.map(o => ({ ...o, event: e.id }))), groups = new Map();
        found.forEach(o => { const key = `${text(o.name)}|${text(o.category)}`, g = groups.get(key) || { o, items: [] }; g.items.push(o); groups.set(key, g); });
        return !found.length ? '' : folded(['Object', 'Category', 'Objects', 'Fields'], [...groups.values()], ({ o, items }) => `<tr><td class="shx-wide">${esc(text(o.name, 100))}${text(o.description) ? `<small>${esc(text(o.description, 250))}</small>` : ''}${more('Entries', table(['UUID', 'Event', 'Attributes'], items.slice(0, 50).map(x => `<tr><td class="vtr-mono">${cell(text(x.uuid, 60))}</td><td>${esc(x.event)}</td><td>${Number(x.attributes) || 0}</td></tr>`).join('')))}</td><td>${cell(text(o.category, 80))}</td><td>${items.length}</td><td class="shx-wide">${cell(uniq(items.flatMap(x => names(x.types))).slice(0, 15).join(', '))}</td></tr>`, 'objects')
            + note('Objects group the attributes of an event. Their contents were not matched with the indicator.');
    }
    const clusterTable = (found, heads = ['Name', 'Galaxy', 'Loaded events']) => folded(heads, found, c => `<tr><td class="shx-wide">${esc(c.name)}${c.aliases.length ? more(`${count(c.aliases.length, 'other name')}`, `<p class="vtr-note">${esc(c.aliases.join(', '))}</p>`) : ''}</td><td>${cell(c.galaxy)}</td><td>${c.events.size}</td></tr>`, 'entries');
    const actors = m => { const found = m.clusters.filter(c => c.kind === 'actor'); return found.length ? clusterTable(found) + note('Clusters that the authors of an event attached to it. MANTIS did not verify an attribution and does not join entries of different galaxies.') : ''; };
    const software = m => [['Malware', 'malware'], ['Tools', 'tool'], ['Campaigns', 'campaign']].map(([title, kind]) => { const found = m.clusters.filter(c => c.kind === kind); return found.length ? `<h5 class="shx-head">${title}</h5>${clusterTable(found)}` : ''; }).join('');
    const techniques = m => { const found = m.clusters.filter(c => c.kind === 'technique'); return found.length ? folded(['Technique', 'Name', 'Loaded events'], found, c => `<tr><td class="vtr-mono">${cell(c.id)}</td><td class="shx-wide">${esc(c.name.replace(/\s*-\s*T\d{4}(\.\d{3})?$/, ''))}</td><td>${c.events.size}</td></tr>`, 'techniques') : ''; };
    function taxonomies(data, m) {
        const rest = m.clusters.filter(c => c.kind === 'other'), map = new Map();
        const tagged = [...m.events.map(e => e.tags), ...m.attrs.map(a => a.tags)], all = tagged.some(t => t.length) ? tagged : [names(data.tags)];
        all.forEach(tags => relevant(tags).forEach(t => { const at = t.indexOf(':'), key = at > 0 ? t.slice(0, at) : 'Other tags'; map.set(key, new Set([...(map.get(key) || []), at > 0 ? t.slice(at + 1).replace(/"/g, '') : t])); }));
        const body = [rest.length ? more(`${count(rest.length, 'galaxy cluster')} of other kinds`, clusterTable(rest)) : '', map.size ? more(`Tags of ${count(map.size, 'taxonomy').replace('taxonomys', 'taxonomies')}`, table(['Taxonomy', 'Values'], [...map].sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => `<tr><td>${esc(k)}</td><td class="shx-wide">${esc([...v].join(', '))}</td></tr>`).join(''))) : ''].join('');
        return body;
    }
    function sections(source) {
        const data = plain(source);
        if (data.error) return wrap([['Provider Access & Errors', 'warning', window.IocSilentPush.errors([data], 'MISP')]]);
        const m = model(data);
        if (!m.attrs.length && !m.events.length) return [];
        const id = `misp|${O.cleanUrl(text(data.indicator, 1000))}|${text(data.collected_at)}`;
        return wrap([['Overview', 'schema', overview(data, m)], ['Distribution & Sharing Restrictions', 'lock', m.legacy ? note('The saved lookup holds no sharing levels, so they are unknown. MANTIS treats it as restricted and leaves it out of AI requests and exports.') : restrictions(m)], ['Matched Events', 'event', m.events.length ? events(id, m) : ''], ['Matched IOC Attributes', 'database', m.attrs.length ? attributes(id, m) : ''], ['Sightings', 'visibility', sightings(m)], ['Warning Lists', 'checklist', warnings(m)], ['Event Objects', 'category', objects(m)],
            ['Threat Actor Associations', 'groups', actors(m)], ['Malware & Campaign Associations', 'bug_report', software(m)], ['MITRE ATT&CK References', 'shield', techniques(m)], ['Galaxy Clusters & Taxonomies', 'label', taxonomies(data, m)]]);
    }

    // ---- Settings ----
    const accessHtml = s => `<div class="vtr">${s.checked_at ? rows([['Connection', 'Reached'], ['API key', 'Accepted'], ['TLS certificate', s.tls || 'Not stated'], ['MISP version', s.version], ['Last successful check', time(s.checked_at)]]) : ''}${s.error ? `<p class="vtr-note" role="alert">${esc(s.error)}</p>` : ''}${note('The check reads only the version of the instance, with one request and the saved settings. It does not show which events the key may see.')}</div>`;
    const access = async check => {
        const response = await fetch(`${API_BASE}/api/misp/access`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ misp_url: localStorage.getItem('ioc_misp_url') || '', misp_key: localStorage.getItem('ioc_misp_key') || '', misp_verify_ssl: localStorage.getItem('ioc_misp_verify_ssl') !== 'false', check }) });
        const data = await response.json();
        return response.ok ? data : { error: typeof data.detail === 'string' ? data.detail : 'The check failed.' };
    };
    document.addEventListener('click', async event => {
        const button = event.target.closest?.('[data-misp-access]'), box = button && document.getElementById('misp-access');
        if (!box) return;
        button.disabled = true;
        box.innerHTML = '<p class="vtr-note" role="status">Checking access...</p>';
        try { box.innerHTML = accessHtml(await access(true)); } catch { box.innerHTML = accessHtml({ error: 'MANTIS could not be reached.' }); }
        button.disabled = false;
    });
    /** Shows the last check when the settings open. This sends no request to MISP. */
    document.addEventListener('DOMContentLoaded', () => {
        const box = document.getElementById('misp-access');
        if (box) new IntersectionObserver((entries, observer) => {
            if (!entries.some(e => e.isIntersecting)) return;
            observer.disconnect();
            access(false).then(state => { if (state.checked_at && !box.innerHTML) box.innerHTML = accessHtml(state); }).catch(() => {});
        }).observe(box.parentElement);
    });
    window.IocMisp = { sections, accessHtml };
})();

/**
 * ThreatActorUsernames results: user names that others saw in forums and channels. Shared parts are in ioc-observations.js.
 * A name is no identity, so there are no links to profiles and no searches for the same name elsewhere.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, list, plain } = window.IocVirusTotal.ui;
    const { cell, note, time, grid, wrap } = O, text = (v, limit = 200) => O.flat(v).replace(/\s+/g, ' ').slice(0, limit), whole = v => Number.isInteger(v) && v >= 0 ? v : null;
    const KIND = { exact: 'Exact', partial: 'Partial', other: 'Not in the name' };
    function read(row, keyword) {
        const r = typeof row === 'string' ? { username: row } : plain(row), name = text(r.username || r.name || r.user), low = name.toLowerCase(), asked = keyword.toLowerCase();
        return { name, source: text(r.source || r.forum || r.platform), match: KIND[r.match] ? r.match : !asked ? '' : low === asked ? 'exact' : low.includes(asked) ? 'partial' : 'other' };
    }
    function sections(source, keyword = '') {
        const data = plain(source);
        if (data.error) return wrap([['Provider Access & Errors', 'warning', window.IocSilentPush.errors([data], 'ThreatActorUsernames')]]);
        const seen = new Set(), all = list(data.results).map(r => read(r, text(data.keyword) || keyword)).filter(r => r.name), items = all.filter(r => { const key = `${r.name}|${r.source}`; return !seen.has(key) && seen.add(key); });
        if (!items.length) return [];
        const s = plain(data.summary), stated = whole(s.reported ?? data.count), n = kind => items.filter(r => r.match === kind).length, labelled = items.some(r => r.source), joined = Math.max(all.length - items.length, whole(s.duplicates) || 0);
        const id = `tau|${text(data.keyword) || keyword}|${text(data.collected_at)}`;
        return wrap([
            ['Overview', 'person_search', rows([['Loaded records', items.length.toLocaleString()], ['Stated by the provider', stated !== null ? stated.toLocaleString() : 'Not stated'], ['Exact matches', items.some(r => r.match) ? n('exact').toLocaleString() : ''], ['Partial matches', items.some(r => r.match) ? n('partial').toLocaleString() : ''], ['Equal records joined', joined || ''], ['Collected by MANTIS', data.collected_at ? O.collected(data) : 'Not recorded']])
                + note('ThreatActorUsernames provides community-collected username sightings. Identical usernames do not establish shared identity, malicious activity or threat actor attribution.')],
            ['Matched Username Records', 'badge', grid(id, items, { heads: ['User name', 'Match', ...(labelled ? ['Source label'] : [])], many: 'records', always: true, sizes: [10, 25], text: r => `${r.name} ${r.source}`, filters: [{ key: 'match', label: 'Matches', of: r => KIND[r.match] || 'Not recorded' }, { key: 'source', label: 'Source labels', of: r => r.source || 'Not stated' }],
                sort: { best: ['Exact matches first', (a, b) => (a.match !== 'exact') - (b.match !== 'exact') || a.name.localeCompare(b.name)], az: ['Name A to Z', (a, b) => a.name.localeCompare(b.name)], za: ['Name Z to A', (a, b) => b.name.localeCompare(a.name)] },
                row: r => `<tr><td class="shx-wide vtr-mono">${esc(r.name)}</td><td>${KIND[r.match] || 'Not recorded'}</td>${labelled ? `<td class="shx-wide">${cell(r.source)}</td>` : ''}</tr>` }) + note('Exact means the same text without regard to upper and lower case. A partial match is not an alias.')],
            ['Dataset Freshness & Coverage', 'schedule', rows([['Provider', { html: '<a class="tgm-link" href="https://threatactorusernames.com/" target="_blank" rel="noopener noreferrer">ThreatActorUsernames</a>' }], ['Dataset updated', time(data.dataset_updated) || 'Dataset freshness not reported by provider.'], ['Loaded and stated records', stated !== null ? `${items.length.toLocaleString()} of ${stated.toLocaleString()}` : 'The provider states no total.']])
                + note('The provider does not document how it matches names or whether it cuts long answers. Its terms do not mention AI services or passing data on, so MANTIS leaves these records out of AI requests and exports.')]]);
    }
    window.IocThreatActorUsernames = { sections };
})();

/**
 * Reputation Feeds results of an IOC lookup: matches in the local feed copies, and which feeds could answer.
 */
(() => {
    const M = window.MantisUtils, esc = M.escapeHtml;
    const { rows, more, table, copyBtn, external, list, plain, has, count, sentence } = window.IocVirusTotal.ui;
    const { utc } = window.IocThreatFox;

    const STATES = { healthy: ['Checked', 'valid'], stale: ['Stale', 'medium'], unavailable: ['No local data', 'high'], disabled: ['Disabled', 'neutral'], not_configured: ['API key required', 'neutral'], unsupported: ['Not applicable', 'neutral'], separate: ['Searched by NetAPI', 'neutral'] };
    const HEALTH = { healthy: ['Healthy', 'valid'], partial: ['Partial coverage', 'medium'], stale: ['Stale', 'medium'], unavailable: ['No local data', 'high'], unsupported: ['Not applicable', 'neutral'] };
    const KINDS = { ip: 'IP', domain: 'Domain', url: 'URL', md5: 'MD5', sha1: 'SHA-1', sha256: 'SHA-256', hash: 'Hash' };
    const synced = value => value ? utc(`${String(value).slice(0, 19)}Z`) : '';
    const badge = ([label, tone]) => M.badge(tone, label);

    /** Matches of a response, also of one saved by an earlier version, which had one entry per feed name. */
    function matchesOf(data) {
        if (!data || typeof data !== 'object') return [];
        if (Array.isArray(data.matches)) return data.matches.filter(m => m && typeof m === 'object');
        return Object.entries(data).filter(([name, r]) => !['error', 'note', 'coverage'].includes(name) && r && typeof r === 'object' && !Array.isArray(r)).map(([name, r]) => {
            const { Value, Confidence, 'First Seen': first, 'Last Seen': last, ...metadata } = r;
            return { feed: name, source: name, value: Value, confidence: Confidence, first_seen: /^\d{4}-/.test(first || '') ? first : '', last_seen: /^\d{4}-/.test(last || '') ? last : '', metadata, saved: true };
        });
    }

    const facts = object => Object.entries(plain(object)).filter(([, v]) => has(v) && !(Array.isArray(v) && !v.length));
    const text = value => typeof value === 'object' ? JSON.stringify(value) : String(value);
    const referencesOf = m => facts(m.metadata).flatMap(([key, v]) => /^(reference|references|link|url|report)$/i.test(key) ? [].concat(v) : []).filter(v => M.safeUrl(v));
    const descriptionOf = m => plain(m.metadata).description || plain(m.metadata).msg || '';
    const tagsOf = m => [].concat(plain(m.metadata).tags || []).map(String).filter(Boolean);

    function matchHtml(m, index) {
        const refs = referencesOf(m), tags = tagsOf(m), rest = facts(m.metadata).filter(([k]) => !/^(reference|references|link|url|report|description|msg|tags)$/i.test(k));
        return `<div class="vtr-rule" data-feed-match="${index}"${/^kaspersky/i.test(m.source) ? ' data-ai-withheld' : ''}>
            <div class="vtr-rule-head"><strong>${esc(m.feed || m.source)}</strong>${m.context ? M.badge('informational', 'Context', m.note) : ''}${m.stale ? badge(STATES.stale) : ''}
                <button type="button" class="sigma-btn-secondary hd-small" data-feed-case>${M.icon('add')} Add to Case</button></div>
            ${m.note ? `<p class="vtr-note">${esc(m.note)}.</p>` : ''}
            ${rows([[m.network ? 'Matched range' : 'Matched indicator', { html: `<span class="tfx-value"><code>${esc(m.network || m.value || '')}</code>${copyBtn(m.network || m.value || '', 'match')}</span>` }],
                ['Classification', m.category ? sentence(m.category) : ''], ['Confidence stated by the feed', m.confidence ? sentence(m.confidence) : ''], ['Description', descriptionOf(m)],
                ['First seen', utc(m.first_seen)], ['Last seen', utc(m.last_seen)], ['Feed updated in MANTIS', synced(m.synced_at)],
                ['References', refs.length ? { html: refs.slice(0, 3).map((r, i) => external(r, refs.length > 1 ? `Reference ${i + 1}` : 'Open reference')).join(', ') } : '']])}
            ${tags.length ? `<div class="vtr-tags">${tags.slice(0, 15).map(t => `<span class="vtr-tag">${esc(t)}</span>`).join('')}</div>` : ''}
            ${rest.length ? more('More details from the feed', rows(rest.map(([k, v]) => [sentence(k), text(v).slice(0, 1500)]))) : ''}</div>`;
    }

    function overview(data, matches, at) {
        const c = plain(data.coverage), feeds = new Set(matches.map(m => m.source)), origins = new Set(matches.map(m => m.origin || m.source)), known = has(c.checked);
        return `${rows([['Matching feeds', matches.length ? `${feeds.size}${origins.size < feeds.size ? `, from ${count(origins.size, 'original list')}` : ''}` : '0'], ['Checked feeds', known ? `${c.checked} of ${c.eligible} eligible` : 'Not recorded'],
                ['Indexed records in checked feeds', known ? Number(c.records).toLocaleString() : ''], ['Latest feed update', synced(c.last_sync)], ['Feed health', HEALTH[c.health] ? { html: badge(HEALTH[c.health]) } : ''],
                ['Lookup performed', at ? utc(new Date(at).toISOString()) : '']])}
            ${data.note ? `<p class="vtr-note${data.lookup_status === 'unavailable' ? ' is-warn' : ''}">${esc(data.note)}</p>` : ''}
            <p class="vtr-note">${matches.length ? 'A listing repeats what the feed published. Several feeds can copy the same source, so more listings are not independent confirmation.' : 'A missing match is not evidence that an indicator is benign.'} Lookups use the local feed copies only.</p>`;
    }

    function coverage(data) {
        const c = plain(data.coverage), feeds = list(c.feeds);
        if (!feeds.length) return '';
        const order = Object.keys(STATES), sorted = [...feeds].sort((a, b) => ['unavailable', 'stale', 'healthy', 'not_configured', 'disabled', 'separate', 'unsupported'].indexOf(a.state) - ['unavailable', 'stale', 'healthy', 'not_configured', 'disabled', 'separate', 'unsupported'].indexOf(b.state));
        const row = f => `<tr><td><strong>${esc(f.name)}</strong>${f.error || f.note ? `<small class="tfx-desc${f.error ? ' is-warn' : ''}">${esc([f.error, f.note].filter(Boolean).join('. '))}</small>` : ''}</td>
            <td>${esc(list(f.types).map(t => KINDS[t] || t).join(', '))}</td><td>${Number(f.records || 0).toLocaleString()}</td><td>${esc(synced(f.last_success) || 'Never')}</td><td>${badge(STATES[order.includes(f.state) ? f.state : 'unavailable'])}</td></tr>`;
        const main = sorted.filter(f => ['healthy', 'stale', 'unavailable'].includes(f.state)), other = sorted.filter(f => !main.includes(f)), heads = ['Feed', 'Indicator types', 'Records', 'Last update', 'Status'];
        return more('Feed Coverage', `${main.length ? table(heads, main.map(row).join('')) : ''}${other.length ? more('Feeds that were not searched', table(heads, other.map(row).join('')), String(other.length)) : ''}`,
            `${c.checked} checked${c.stale ? `, ${c.stale} stale` : ''}${c.unavailable ? `, ${c.unavailable} without data` : ''}`);
    }

    function sections(data, { at }) {
        const matches = matchesOf(data);
        if (!matches.length) return [];
        const wrap = html => `<div class="vtr vt-details-grid">${html}</div>`, own = matches.map((m, i) => [m, i]);
        const threats = own.filter(([m]) => !m.context), context = own.filter(([m]) => m.context), items = part => part.map(([m, i]) => matchHtml(m, i));
        const cut = part => part.slice(0, 8).join('') + (part.length > 8 ? more('More matches', part.slice(8).join(''), String(part.length - 8)) : '');
        return [{ title: 'Reputation Feeds Overview', icon: 'description', html: wrap(overview(data, matches, at) + coverage(data)) },
            ...(threats.length ? [{ title: 'Feed Matches', icon: 'list_alt', html: wrap(cut(items(threats))) }] : []),
            ...(context.length ? [{ title: 'Context Lists', icon: 'info', html: wrap(`<p class="vtr-note">These lists also contain legitimate services or publications. A match describes the indicator and is not a threat finding.</p>${cut(items(context))}`) }] : [])];
    }
    /** Shown below the state of a lookup without matches. */
    const stateExtra = (data, at) => data?.coverage ? `<div class="vtr">${overview(data, [], at)}${coverage(data)}</div>` : '';

    document.addEventListener('click', event => {
        const button = event.target.closest?.('[data-feed-case]');
        if (!button) return;
        const run = window.IocSearch.runFor(button.closest('.result-block')), m = matchesOf(run.results.reputation_feeds)[button.closest('[data-feed-match]').dataset.feedMatch], T = window.CaseTools, at = run.sources.get('reputation_feeds')?.at;
        const snapshot = Object.fromEntries([['Feed', m.feed], ['Matched value', m.network || m.value], ['Classification', m.category], ['Stated confidence', m.confidence], ['Description', descriptionOf(m)], ['First seen', m.first_seen], ['Last seen', m.last_seen],
            ['Feed updated', m.synced_at], ['Note', m.note], ['References', referencesOf(m).join(', ')], ['Tags', tagsOf(m).join(', ')]].filter(([, v]) => v).map(([k, v]) => [k, String(v).slice(0, 1000)]));
        T.addToCase({ open: 'indicators', items: [T.iocItem(run.indicator, 'A new indicator starts with the assessment Unknown. An existing one is linked and keeps its assessment.'),
            T.evidenceItem({ kind: 'intelligence', title: `${m.feed || m.source}: ${m.network || m.value}`, source: m.feed || m.source, record_id: `feed:${m.source}:${m.network || m.value}`, url: referencesOf(m)[0] || M.safeUrl(m.feed_url) || '', published_at: '', collected_at: at ? new Date(at).toISOString() : undefined, snapshot })] });
    });

    window.IocFeeds = { sections, matchesOf, stateExtra };
})();

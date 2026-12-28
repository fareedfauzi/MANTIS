/**
 * OpenPhish results: records of the local copy of the Community Feed, and how current that copy is. Shared parts are in ioc-observations.js.
 * Reported addresses are shown defanged and never as links. Nothing here sends a request.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, more, list, plain, has, count, copyBtn } = window.IocVirusTotal.ui;
    const { cell, note, muted, time, grid, uniq, cleanUrl, wrap } = O, text = v => O.flat(v).slice(0, 2000);
    const MATCH = { url: 'Same URL', host: 'Same host' };
    const PRESENCE = { latest: 'Present in latest snapshot', historical: 'Historical only', unknown: 'Snapshot presence unknown' };
    const STATE = {
        fresh: ['Fresh', 'valid', 'The last update worked and is recent.'], stale: ['Out of date', 'medium', 'The last successful update is too old. Newer reports are missing here.'],
        partial: ['Partly read', 'medium', 'The last update worked, but some records of the feed could not be read.'], empty: ['Empty snapshot', 'medium', 'The last update worked, but the feed listed no address.'],
        failed: ['Update failed', 'high', 'The latest update did not work. The records below are from an earlier one.'], invalid: ['Update rejected', 'high', 'The latest download was not a usable copy of the feed, so MANTIS kept the earlier one.'],
        not_initialized: ['No local data', 'high', 'MANTIS has not downloaded the feed yet.'], legacy: ['Not recorded', 'neutral', 'An earlier version of MANTIS stored these records and did not note how the update ended.'],
        disabled: ['Switched off', 'neutral', ''], not_authorized: ['Off on this server', 'neutral', ''], unknown: ['Not recorded', 'neutral', 'This lookup was saved without the state of the feed. The present state of the feed is not used to judge it.']
    };
    const OUTCOME = { ok: 'New version imported', not_modified: 'Checked, the feed had not changed', failed: 'Failed', invalid: 'Rejected', none: 'No update yet', unknown: 'Not recorded' };
    const number = v => typeof v === 'number' && Number.isFinite(v) ? v.toLocaleString() : 'Not recorded';
    /** MANTIS wrote these times always in UTC, in older lookups without saying so. */
    const stamp = v => /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$/.test(text(v)) ? `${text(v)}Z` : text(v);

    function read(row, match) {
        const r = plain(row);
        return { url: cleanUrl(r.url || r.normalized_url), host: text(r.domain), match: MATCH[r.match] ? r.match : match, presence: PRESENCE[r.presence] ? r.presence : 'unknown', first: stamp(r.first_seen), last: stamp(r.last_seen) };
    }
    const healthOf = data => { const f = plain(data.feed); return { ...f, state: STATE[f.state] ? f.state : 'unknown' }; };

    function health(f) {
        const [label, level, sentence] = STATE[f.state];
        return `<p class="oph-state">${M.badge(level, label)} <span>${esc(f.note || sentence)}</span></p>${f.reason ? note(`Reason: ${esc(f.reason)}.`) : ''}
            ${['stale', 'failed', 'invalid', 'not_initialized', 'empty', 'partial', 'legacy', 'unknown'].includes(f.state) ? note('A missing match says little in this state.') : ''}`;
    }
    const freshness = f => ({ fresh: 'Recent', stale: 'Out of date' })[f.freshness] || 'Unknown';
    const information = f => !has(f.refresh_hours) ? '' : more('Update details', rows([['Latest update attempt', time(f.last_attempt) || 'Not recorded'], ['Result of that attempt', OUTCOME[f.outcome] || 'Not recorded'], ['Last successful update', time(f.last_success) || 'None'], ['Age of the local copy', freshness(f)],
        ['Update interval', `Every ${f.refresh_hours} hours while MANTIS runs`], ['Counts as out of date after', `${f.stale_after_hours} hours`], ['Records in the latest snapshot', number(f.snapshot_records)], ['Records that could not be read', f.rejected_records ? number(f.rejected_records) : ''], ['Stored records', number(f.retained_records)]])
        + note('A lookup reads only the local copy. Updates run with the reputation feeds, not with a lookup.')) + (f.license ? note(esc(f.license)) : '');

    function overview(data, f, records) {
        const s = plain(data.summary), n = key => records.filter(r => r.presence === key).length, total = has(s.total) ? s.total : records.length;
        const match = { exact: 'Same URL', domain: 'Same host name' }[data.match] || 'No match within the checked scope';
        return rows([['Match', match], ['Loaded records', s.total > records.length || s.more_stored ? `${records.length} of ${s.more_stored ? 'more than ' : ''}${number(total)} stored` : records.length.toLocaleString()], ['In the latest snapshot', n('unknown') === records.length ? 'Unknown' : `${n('latest')} of the loaded records`], ['Historical only', n('historical') || ''],
            ['Provider product', data.tier || 'Community Feed'], ['Last successful update', time(f.last_success) || 'Not recorded'], ['Records in the latest snapshot', has(f.snapshot_records) ? number(f.snapshot_records) : ''], ['Looked up', data.collected_at ? time(data.collected_at) : '']])
            + note(esc(s.scope || (data.match === 'domain' ? 'Addresses on exactly this host name.' : 'This exact address.')))
            + note('OpenPhish supplies only the addresses. Dates, counts and the comparison with the latest snapshot come from MANTIS. A record does not show that a page is online, and a missing one does not show that an address is safe.');
    }
    const detail = r => rows([['Reported URL', r.url ? { html: `${esc(M.defangIoc(r.url))} ${copyBtn(M.defangIoc(r.url), 'defanged URL')}` } : '', true], ['Host', M.defangIoc(r.host), true], ['Match', MATCH[r.match]], ['Latest snapshot', PRESENCE[r.presence]], ['First imported by MANTIS', time(r.first) || 'Not recorded'], ['Last seen in the feed', time(r.last) || 'Not recorded'], ['Source', 'OpenPhish Community Feed, local copy']]);
    const by = pick => (a, b) => pick(a).localeCompare(pick(b), undefined, { numeric: true });
    const reported = (id, records) => grid(id, records, { heads: ['Reported URL', 'Match', 'Latest snapshot', 'First imported (UTC)', 'Last seen in feed (UTC)'], many: 'records', always: true, detail, date: r => r.last.slice(0, 10), text: r => `${r.url} ${r.host}`,
        filters: [{ key: 'match', label: 'Matches', of: r => MATCH[r.match] }, { key: 'presence', label: 'Snapshots', of: r => PRESENCE[r.presence] }],
        sort: { newest: ['Last seen, newest first', (a, b) => b.last.localeCompare(a.last)], oldest: ['Last seen, oldest first', by(r => r.last)], first: ['First imported, newest first', (a, b) => b.first.localeCompare(a.first)], url: ['URL', by(r => r.url)] },
        row: (r, toggle) => `<tr><td class="shx-wide oph-url">${toggle}<span class="vtr-mono">${esc(M.defangIoc(r.url)) || muted('Not stated')}</span></td><td>${esc(MATCH[r.match])}</td><td>${esc(PRESENCE[r.presence])}</td><td class="shx-time">${cell(time(r.first).replace(' UTC', ''))}</td><td class="shx-time">${cell(time(r.last).replace(' UTC', ''))}</td></tr>` });
    function history(records) {
        const past = records.filter(r => r.presence === 'historical'), first = records.map(r => r.first).filter(Boolean).sort(), last = past.map(r => r.last).filter(Boolean).sort();
        if (!past.length) return '';
        return rows([['Records that left the feed', past.length.toLocaleString()], ['Earliest import by MANTIS', time(first[0])], ['Last seen in the feed', last.length > 1 && last[0] !== last[last.length - 1] ? `${time(last[0])} to ${time(last[last.length - 1])}` : time(last[0])]])
            + note('These dates show when MANTIS read the feed, not when OpenPhish found the page. An address that left the feed was not necessarily taken down.');
    }
    const sources = () => rows([['OpenPhish', { html: `<a class="tgm-link" href="https://openphish.com/" target="_blank" rel="noopener noreferrer">openphish.com</a>` }], ['About the feeds', { html: `<a class="tgm-link" href="https://openphish.com/phishing_feeds.html" target="_blank" rel="noopener noreferrer">Phishing feeds</a>` }]])
        + note('The Community Feed holds no brand, IP address, network, certificate, page title or time of discovery, so MANTIS shows none.');

    function sections(source) {
        const data = plain(source);
        if (data.error) return wrap([['Provider Access & Errors', 'warning', window.IocSilentPush.errors([data], 'OpenPhish')]]);
        const seen = new Map(), usual = data.match === 'exact' ? 'url' : 'host';
        list(data.results).map(r => read(r, usual)).filter(r => r.url).forEach(r => { const key = `${r.url}|${r.first}|${r.last}`; if (!seen.has(key)) seen.set(key, r); });
        const records = [...seen.values()], f = healthOf(data);
        if (!records.length) return [];
        return wrap([['Overview', 'public', overview(data, f, records)], ['Feed Health', 'monitor_heart', health(f) + information(f)], ['Reported Phishing URLs', 'phishing', reported(`openphish|${records[0].host}|${usual}|${text(data.collected_at)}|${records.length}|${records[0].url}`, records)],
            ['Historical Observations', 'history', history(records)], ['Source References', 'link', sources()]]);
    }
    /** Shown below the state of a lookup without a match, so the reader sees what the answer is worth. */
    const stateExtra = data => { const f = healthOf(plain(data)); return data?.feed ? `<div class="vtr shx obx" data-ai-withheld>${data.summary?.scope && !['disabled', 'not_authorized'].includes(f.state) ? note(`Checked: ${esc(data.summary.scope)}`) : ''}${f.state === 'fresh' ? '' : health(f)}${information(f)}</div>` : ''; };
    window.IocOpenPhish = { sections, stateExtra };
})();

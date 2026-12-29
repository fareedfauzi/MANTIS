/**
 * Shared parts of the RansomLook and Ransomware.live results: victims that ransomware groups name on their leak sites.
 * A listing is a claim of the group. Addresses of leak sites, texts of notes and messages of negotiations are never shown.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, list, plain, has, count } = window.IocVirusTotal.ui;
    const { cell, note, muted, time, grid, bars, uniq } = O;
    /** Older lookups were saved before the backend cleaned the texts. */
    const text = (v, limit = 400) => O.flat(v).replace(/<[^>]*>/g, ' ').replace(/(?:[a-z][a-z+]*:\/\/)?[^\s/]*\.onion\S*|[a-z][a-z+]*:\/\/\S+/gi, '[link removed]').replace(/[^\s@]+@[^\s@]+\.[a-z]{2,}/gi, '[address removed]').replace(/\s+/g, ' ').trim().slice(0, limit);
    const day = v => /^\d{4}-\d\d-\d\d/.exec(O.flat(v))?.[0] || '', names = (v, most = 60) => uniq(list(v).map(x => text(x && typeof x === 'object' ? x.name || x.id : x, 120)).filter(Boolean)).slice(0, most), whole = v => Number.isInteger(v) && v >= 0 ? v : null;
    const site = v => { const host = O.flat(v).toLowerCase().replace(/^[a-z][a-z+]*:\/\//, '').split(/[/?#]/)[0].split('@').pop().replace(/:\d+$/, ''); return /^([\w-]+\.)+[a-z][\w-]+$/.test(host) && !host.endsWith('.onion') ? host : ''; };
    const web = (v, only) => { try { const u = new URL(O.flat(v)); return u.protocol === 'https:' && !u.username && !u.hostname.endsWith('.onion') && (!only || only.test(u.hostname)) ? O.cleanUrl(u.href) : ''; } catch { return ''; } };
    const anchor = (url, label) => `<a class="tgm-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`;
    function read(value) {
        const v = plain(value), press = plain(v.press);
        return { name: text(v.name || v.post_title || v.victim, 200), group: text(v.group || v.group_name, 100), description: text(v.description, 1500), website: site(v.website), country: text(v.country, 60), sector: text(v.sector || v.activity, 100), discovered: O.flat(v.discovered), published: O.flat(v.published), attack: O.flat(v.attack_date),
            page: web(v.source_url, /(^|\.)ransomware\.live$/), press: web(v.press_url || press.link), pressTitle: text(v.press_title || press.title, 200) };
    }
    /** The same claim once: equal group, victim and day. The backend does the same for new lookups. */
    function victims(...parts) {
        const seen = new Map();
        for (const v of parts.flatMap(list).map(read)) { const key = [v.group, v.name, day(v.discovered) || day(v.published)].join('|').toLowerCase(); if (v.name && !seen.has(key)) seen.set(key, v); }
        return [...seen.values()];
    }
    const tally = (items, pick) => { const map = new Map(); items.forEach(v => { const key = pick(v); if (key) map.set(key, (map.get(key) || 0) + 1); }); return [...map].map(([value, n]) => ({ value, n })).sort((a, b) => b.n - a.n || a.value.localeCompare(b.value)); };
    const when = v => day(v.discovered) || day(v.published) || day(v.attack), CLAIM = 'A listing is a claim of the group. It does not confirm a breach, and the website of a named organization is no malicious indicator.';
    const detail = v => rows([['Description from the listing', v.description], ['Discovered', time(v.discovered)], ['Published', time(v.published)], ['Attack date stated', time(v.attack)], ['Website of the organization', v.website ? `${M.defangIoc(v.website)}. This is the named organization, not infrastructure of the group.` : ''], ['Record at Ransomware.live', v.page ? { html: anchor(v.page, 'Open the record') } : ''], ['Press report', v.press ? { html: anchor(v.press, v.pressTitle || 'Open the report') } : '']]);
    function table(id, items) {
        const some = pick => items.some(pick), groups = some(v => v.group), country = some(v => v.country), sector = some(v => v.sector);
        return grid(id, items, { heads: ['Date', 'Organization named', ...(groups ? ['Group'] : []), ...(country ? ['Country'] : []), ...(sector ? ['Sector'] : [])], many: 'claims', always: true, sizes: [10, 25, 50], detail, date: when, text: v => [v.name, v.group, v.country, v.sector, v.website, v.description].join(' '),
            filters: [{ key: 'group', label: 'Groups', of: v => v.group || 'Not stated' }, { key: 'country', label: 'Countries', of: v => v.country || 'Not stated' }, { key: 'sector', label: 'Sectors', of: v => v.sector || 'Not stated' }, { key: 'month', label: 'Months', of: v => when(v).slice(0, 7) || 'No date' }],
            sort: { newest: ['Newest first', (a, b) => when(b).localeCompare(when(a))], oldest: ['Oldest first', (a, b) => (when(a) || '~').localeCompare(when(b) || '~')], name: ['Name', (a, b) => a.name.localeCompare(b.name)] },
            row: (v, toggle) => `<tr><td class="cap-time">${toggle}${cell(when(v))}</td><td class="shx-wide">${esc(v.name)}</td>${groups ? `<td>${cell(v.group)}</td>` : ''}${country ? `<td>${M.country(v.country) || cell('')}</td>` : ''}${sector ? `<td class="shx-wide">${cell(v.sector)}</td>` : ''}</tr>` }) + (items.length ? note(CLAIM) : '');
    }
    const target = (html, id) => html.replace(/data-obs-set=/g, `data-obs-for="${esc(id)}" data-obs-set=`);
    function timeline(id, items) {
        const months = tally(items, v => when(v).slice(0, 7)).sort((a, b) => a.value.localeCompare(b.value)).slice(-36), none = items.filter(v => !when(v)).length;
        const drawn = target(bars('Loaded claims by month', 'month', months.map(m => ({ value: m.value, label: m.value, count: m.n })), {}, 'claims'), id);
        return drawn ? drawn + note(`By the date of discovery, or of publication when no discovery is stated.${none ? ` ${count(none, 'claim')} without a date ${none === 1 ? 'is' : 'are'} not shown.` : ''} A click filters the table above.`) : '';
    }
    function spread(id, items) {
        const part = (title, key, found) => found.length < 2 ? '' : `<div><h5 class="shx-head">${title}</h5>${M.rankList(found.slice(0, 10).map(f => ({ value: f.value, count: f.n })), { name: r => key === 'country' ? M.country(r.value) : esc(r.value), denominator: items.length, attrs: r => `data-obs-for="${esc(id)}" data-obs-set="${esc(`${key}=${r.value}`)}" title="Show only these claims"` })}${found.length > 10 ? note(`10 of ${found.length} are shown.`) : ''}</div>`;
        const body = part('Countries', 'country', tally(items, v => v.country)) + part('Sectors', 'sector', tally(items, v => v.sector));
        return body ? `<div class="cap-split">${body}</div>${note('Counts of the loaded claims, not of the whole dataset of the provider.')}` : '';
    }
    /** Facts that both overviews share. */
    function facts(data, items) {
        const c = plain(data.coverage), s = plain(data.summary), dates = items.map(when).filter(Boolean).sort(), total = whole(c.total);
        return [['Loaded claims', items.length.toLocaleString()], ['Total stated', total !== null && total > items.length ? total.toLocaleString() : ''], ['Equal claims joined', whole(s.joined) || ''], ['Groups in the claims', tally(items, v => v.group).length || ''], ['Period of the loaded claims', dates.length ? uniq([dates[0], dates[dates.length - 1]]).join(' to ') : '']];
    }
    const errors = (data, label) => list(data.errors).length ? window.IocSilentPush.errors(list(data.errors), label) : '';
    window.IocClaims = { text, names, whole, day, victims, table, timeline, spread, facts, errors, anchor, web, CLAIM, has };
})();

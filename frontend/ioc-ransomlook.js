/** RansomLook results: ransomware groups, actors and victim claims. Shared parts are in ioc-claims.js. */
(() => {
    const O = window.IocObservations, C = window.IocClaims, esc = window.MantisUtils.escapeHtml, { rows, list, plain } = window.IocVirusTotal.ui, { note, cell, copied } = O;
    /** Lookups that were saved before keep their parts under other names. */
    function model(data) {
        const old = plain(data.normalized), group = plain(plain(old.group).name ? old.group : data.group), actor = plain(plain(data.actor).name ? data.actor : list(old.actors)[0]), sites = list(group.locations);
        return { legacy: !data.coverage, items: C.victims(data.victims, data.posts, data.recent_posts, old.victims, old.posts),
            group: { name: C.text(group.name, 100), aliases: C.names(group.aliases), description: C.text(group.description || group.meta, 2000), status: C.text(group.status, 40), raas: typeof group.raas === 'boolean' ? group.raas : null, sites: C.whole(group.sites) ?? (sites.length || null), online: C.whole(group.sites_online) },
            actor: { name: C.text(actor.name, 100), aliases: C.names(actor.aliases), description: C.text(actor.description, 2000), role: C.text(actor.role, 100), groups: C.names(list(actor.groups).length ? actor.groups : plain(actor.relations).groups) },
            wallets: (list(data.wallets).length ? list(data.wallets) : list(plain(old.crypto).wallets)).map(plain).map(w => ({ address: O.flat(w.address).slice(0, 200), chain: C.text(w.blockchain, 40), n: C.whole(w.transactions ?? w.tx_count) })).filter(w => /^[\w:]{20,}$/.test(w.address)) };
    }
    function sections(source) {
        const data = plain(source);
        if (data.error) return O.wrap([['Provider Access & Errors', 'warning', window.IocSilentPush.errors([data], 'RansomLook')]]);
        const m = model(data), { group: g, actor: a } = m;
        if (!m.items.length && !g.name && !a.name && !m.wallets.length) return [];
        const id = `ransomlook|${O.flat(data.query)}|${O.flat(data.collected_at)}`, asked = C.names(plain(data.coverage).requested);
        return O.wrap([
            ['Overview', 'manage_search', C.errors(data, 'RansomLook') + rows([['Group', g.name], ['Actor', a.name], ...C.facts(data, m.items), ['Payment addresses', m.wallets.length || ''], ['Collected by MANTIS', data.collected_at ? O.collected(data) : 'Not recorded']]) + note(C.CLAIM)],
            ['Ransomware Group & Actor Information', 'groups', (g.name ? rows([['Group', g.name], ['Aliases stated', g.aliases.join(', ')], ['Description', g.description], ['Status', g.status], ['Ransomware as a service', g.raas === null ? '' : g.raas ? 'Yes' : 'No'], ['Sites that RansomLook watches', g.sites !== null ? `${g.sites}${g.online !== null ? `, ${g.online} reachable at its last check` : ''}` : '']]) : '')
                + (a.name ? `<h5 class="shx-head">Actor</h5>${rows([['Name', a.name], ['Aliases stated', a.aliases.join(', ')], ['Role', a.role], ['Groups stated', a.groups.join(', ')], ['Description', a.description]])}` : '') + (g.name || a.name ? note('Names and aliases are those of RansomLook. MANTIS does not join groups with similar names and does not show the addresses of leak sites.') : '')],
            ['Reported Victim Records', 'apartment', C.table(id, m.items)], ['Activity Timeline', 'timeline', C.timeline(id, m.items)], ['Geographic & Industry Distribution', 'public', C.spread(id, m.items)],
            ['Existing Supporting Intelligence', 'account_balance_wallet', m.wallets.length ? O.folded(['Payment address', 'Blockchain', 'Transactions'], m.wallets, w => `<tr><td class="shx-wide vtr-mono">${copied(w.address, 'address').html}</td><td>${cell(w.chain)}</td><td>${w.n ?? O.muted('Not stated')}</td></tr>`, 'addresses') + note('RansomLook connects these addresses with the group. MANTIS did not check them.') : ''],
            ['Source Coverage & Freshness', 'schedule', rows([['Source', { html: C.anchor('https://www.ransomlook.io/', 'RansomLook') }], ['Requested', asked.join(', ')], ['License', 'CC BY 4.0']]) + note('RansomLook states no time of its last update for a lookup. It reports what it saw on leak sites, so a missing name proves nothing.') + (m.legacy ? note('This lookup was saved before MANTIS recorded the coverage.') : '')]]);
    }
    window.IocRansomLook = { sections };
})();

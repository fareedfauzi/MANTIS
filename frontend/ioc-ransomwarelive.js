/** Ransomware.live results: groups, victim claims and the names of YARA rules. Shared parts are in ioc-claims.js. */
(() => {
    const O = window.IocObservations, C = window.IocClaims, M = window.MantisUtils, esc = M.escapeHtml, { rows, list, plain, count } = window.IocVirusTotal.ui, { note, cell, grid, time } = O;
    const LABEL = 'Ransomware.live', codes = (v, pattern) => O.uniq(JSON.stringify(v || []).match(pattern) || []).slice(0, 80);
    function readGroup(value) {
        const g = plain(value), sites = list(g.infrastructure).length ? list(g.infrastructure) : list(g.locations);
        return { name: C.text(g.name, 100), aliases: C.names(g.aliases), description: C.text(g.description, 2000), status: C.text(g.status, 40), victims: C.whole(g.victim_count), first: g.first_seen, last: g.last_seen, techniques: list(g.techniques).length ? C.names(g.techniques) : codes(g.ttps, /\bT\d{4}(?:\.\d{3})?\b/g), cves: codes(g.vulnerabilities, /\bCVE-\d{4}-\d{4,7}\b/g), tools: C.names(g.tools), malware: C.names(g.malware),
            sites: C.whole(g.sites) ?? (sites.length || null), online: C.whole(g.sites_online), notes: C.whole(g.ransomnotes_count), talks: C.whole(g.negotiation_count) };
    }
    /** Names of rules. Older lookups hold the text of a rule, which is not shown. */
    const readRules = value => list(value).map(plain).map(r => ({ name: C.text(r.name || r.rule_name || r.filename, 200), file: C.text(r.file || r.filename, 200), author: C.text(r.author, 200), description: C.text(r.description, 500), date: C.text(r.date, 40), tags: C.names(r.tags), group: C.text(r.group, 100), refs: list(r.references).map(u => C.web(u)).filter(Boolean) })).filter(r => r.name);
    function ruleTable(id, found) {
        return grid(id, found, { heads: ['Rule', 'Author', 'Date', 'Description'], many: 'rules', sizes: [10, 25], text: r => [r.name, r.file, r.author, r.description, r.tags.join(' ')].join(' '), sort: { name: ['Name', (a, b) => a.name.localeCompare(b.name)], newest: ['Newest first', (a, b) => b.date.localeCompare(a.date)] },
            row: r => `<tr><td class="shx-wide vtr-mono">${esc(M.yaraDisplayName ? M.yaraDisplayName(r.name) : r.name)}${r.file && r.file !== r.name ? `<small>${esc(r.file)}</small>` : ''}</td><td>${cell(r.author)}</td><td>${cell(r.date)}</td><td class="shx-wide">${cell(r.description)}${r.refs.length ? `<small>${r.refs.map(u => C.anchor(u, new URL(u).hostname)).join(', ')}</small>` : ''}</td></tr>` })
            + note('Names and metadata only. A listed rule does not mean that a file was scanned. To test files, use the YARA Rule Explorer.');
    }
    const loadedRules = (id, answer) => { const found = readRules(answer.yara); return found.length ? ruleTable(`${id}|rules`, found) : note(esc(answer.note || 'Ransomware.live lists no YARA rule for this group.')); };
    const groupCard = g => rows([['Group', g.name], ['Aliases stated', g.aliases.join(', ')], ['Description', g.description], ['Status', g.status], ['Victims stated by the provider', g.victims !== null ? g.victims.toLocaleString() : ''], ['First seen', time(g.first)], ['Last seen', time(g.last)], ['MITRE ATT&CK', g.techniques.join(', ')], ['Vulnerabilities', g.cves.join(', ')], ['Tools', g.tools.join(', ')], ['Malware', g.malware.join(', ')], ['Sites that the provider watches', g.sites !== null ? `${g.sites}${g.online !== null ? `, ${g.online} reachable at its last check` : ''}` : '']]);
    function sections(source) {
        const data = plain(source);
        if (data.error) return O.wrap([['Provider Access & Errors', 'warning', window.IocSilentPush.errors([data], LABEL)]]);
        const groups = (list(data.groups).length ? list(data.groups) : data.group ? [data.group] : []).map(readGroup).filter(g => g.name), items = C.victims(data.victims, ...list(data.groups).map(g => plain(g).victims)), rules = readRules(data.yara), legacy = !data.coverage;
        if (!groups.length && !items.length && !rules.length) return [];
        const id = `rwlive|${O.flat(data.query)}|${O.flat(data.collected_at)}`, tier = { pro: 'API-PRO with a key', public: 'Public API v2 without a key' }[data.api] || 'Not recorded', notes = groups.filter(g => g.notes || g.talks);
        return O.wrap([
            ['Overview & API Tier', 'monitoring', C.errors(data, LABEL) + rows([['Groups found', groups.map(g => g.name).join(', ')], ...C.facts(data, items), ['API', tier], ['Collected by MANTIS', data.collected_at ? O.collected(data) : 'Not recorded']]) + note(C.CLAIM)],
            ['Ransomware Group Information', 'groups', groups.length ? groups.map(groupCard).join('<hr class="rwx-line">') + note('Names and aliases are those of Ransomware.live. MANTIS does not join groups with similar names.') : ''],
            ['Reported Victim Records', 'apartment', C.table(id, items)], ['Activity Timeline', 'timeline', C.timeline(id, items)], ['Geographic & Industry Distribution', 'public', C.spread(id, items)],
            ['YARA Rule References', 'code', rules.length ? ruleTable(`${id}|rules`, rules) : groups.length ? groups.slice(0, 3).map(g => O.loader({ id: `${id}|yara|${g.name}`, provider: LABEL, url: '/api/rwlive/yara', keyName: 'rwlive_key', body: { group: g.name }, label: `Load Rule Names for ${g.name}`, cost: 'Sends one request to Ransomware.live.', symbol: 'code', show: answer => loadedRules(`${id}|${g.name}`, answer) })).join('') : ''],
            ['Permitted Supporting References', 'description', notes.length ? O.folded(['Group', 'Ransom notes', 'Negotiations'], notes, g => `<tr><td class="shx-wide">${esc(g.name)}</td><td>${g.notes !== null ? count(g.notes, 'note') : O.muted('Not stated')}</td><td>${g.talks !== null ? count(g.talks, 'negotiation') : O.muted('Not stated')}</td></tr>`, 'groups') + note('Only the numbers. MANTIS leaves texts of notes, messages and demands out of this lookup.') : ''],
            ['Source Coverage & Freshness', 'schedule', rows([['Source', { html: C.anchor('https://www.ransomware.live/', LABEL) }], ['Requested', C.names(plain(data.coverage).requested).join(', ')], ['Dataset updated', 'Not stated for a lookup']]) + note('The public API shows victims with a delay. The terms allow free use only for non-commercial purposes and do not allow passing data on, so MANTIS leaves these records out of AI requests and exports.') + (legacy ? note('This lookup was saved before MANTIS recorded the coverage.') : '')]]);
    }
    /** Lookups saved while the YARA rows of the Ransomware Monitor were a source of their own. */
    function legacyRules(source) {
        const data = plain(source), found = readRules(data.yara);
        if (data.error) return O.wrap([['Provider Access & Errors', 'warning', window.IocSilentPush.errors([data], 'Ransomware Monitor YARA')]]);
        return found.length ? O.wrap([['YARA Rule References', 'code', ruleTable(`rwyara|${O.flat(data.query)}`, found) + note('Saved lookup. These references are now part of the Ransomware.live result.')]]) : [];
    }
    window.IocRansomwareLive = { sections, legacyRules };
})();

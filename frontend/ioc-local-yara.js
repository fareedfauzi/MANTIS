/** Local YARA rules that name the searched value. A match is a mention in a rule, never a result of a scan. */
(() => {
    const O = window.IocObservations, L = window.IocLocal, M = window.MantisUtils, esc = M.escapeHtml, { rows, list, plain, has, count } = window.IocVirusTotal.ui, { note, cell, uniq } = O, { text } = L;
    const MATCH = { name: 'Rule name', hash_reference: 'Hash reference', metadata: 'Tag or metadata', text: 'Rule text' };
    const howOf = r => MATCH[r.match] || 'Not recorded', nameOf = r => text(r.rule_name || r.rule, 300), copiesOf = r => { const own = list(r.copies).map(plain); return own.length ? own : [{ repository: r.repository || '', repository_label: r.repository_label || r.source || '', file: r.file || '', namespace: r.namespace || '', valid: r.valid }]; };
    const repoOf = c => text(c.repository_label || c.repository, 80) || 'Not stated', validOf = r => r.valid === true ? 'Valid' : r.valid === false ? 'Invalid' : 'Not recorded';
    const shownText = new Map(), reading = new Set();
    let waiting = false;
    /** The text of a rule is read from this MANTIS when its row is opened. */
    function preview(r) {
        if (has(r.content)) return `<pre class="shx-banner lyr-text">${esc(String(r.content).slice(0, 60000))}</pre>`;
        const c = copiesOf(r)[0], key = [c.repository, nameOf(r), c.namespace].join('|'), known = shownText.get(key);
        if (!c.repository) return note('The rule text was not saved with this lookup.');
        if (!known && !waiting) { waiting = true; setTimeout(fill, 0); }
        return `<div data-lyr-slot="${esc(key)}"${known ? '' : ' data-lyr-wait'}>${known ? `<pre class="shx-banner lyr-text">${esc(known)}</pre>` : note('Loading the rule text')}</div>`;
    }
    // Only opened rows are on the page, so closed ones are never read.
    const fill = () => {
        waiting = false;
        document.querySelectorAll('[data-lyr-wait]').forEach(slot => { slot.removeAttribute('data-lyr-wait'); load(slot.dataset.lyrSlot); });
    };
    async function load(key) {
        if (reading.has(key)) return;
        reading.add(key);
        const [repo, name, namespace] = key.split('|');
        let html;
        try {
            const body = await M.getJson(`/api/yara/rule?${new URLSearchParams({ repo, name, namespace: namespace || '' })}`);
            const code = String(body.source || '').slice(0, 60000);
            shownText.set(key, code);
            if (shownText.size > 60) shownText.delete(shownText.keys().next().value);
            html = code ? `<pre class="shx-banner lyr-text">${esc(code)}</pre>` : note('The rule has no text.');
        } catch (error) { html = `${note(esc(error.message))}<button type="button" class="sigma-btn-secondary hd-small" data-lyr-load>Try Again</button>`; }
        reading.delete(key);
        document.querySelectorAll('[data-lyr-slot]').forEach(slot => { if (slot.dataset.lyrSlot === key) slot.innerHTML = html; });
    }
    document.addEventListener('click', event => {
        const button = event.target.closest?.('[data-lyr-load]');
        if (button) { button.disabled = true; load(button.closest('[data-lyr-slot]').dataset.lyrSlot); }
    });
    function sections(source) {
        const data = plain(source), items = list(data.matches).map(plain).filter(nameOf);
        if (!items.length) return [];
        const repos = L.tagsOf(items, r => copiesOf(r).map(repoOf)), hows = L.tagsOf(items, r => [howOf(r)]), repeated = items.filter(r => copiesOf(r).length > 1).length, waiting = list(data.not_indexed).map(r => text(r, 80));
        const table = O.grid(`yara|${text(data.query, 100)}|${items.length}|${nameOf(items[0])}`, items, { heads: ['Rule', 'Found in', 'Repository', 'Author', 'Date'], many: 'rules', always: true, sizes: [10, 25, 50], text: r => [nameOf(r), r.description, r.author, r.family, ...list(r.tags), ...copiesOf(r).map(repoOf)].map(v => O.flat(v)).join(' '),
            filters: [{ key: 'how', label: 'Matches', of: howOf }, { key: 'repository', label: 'Repositories', of: r => uniq(copiesOf(r).map(repoOf)) }, { key: 'valid', label: 'Validation', of: validOf }], sort: { relevance: ['Best match first', () => 0], name: ['Rule name', (a, b) => nameOf(a).localeCompare(nameOf(b))], newest: ['Newest first', (a, b) => text(b.date).localeCompare(text(a.date))] },
            row: (r, toggle) => `<tr><td class="shx-wide">${toggle}<span class="vtr-mono">${esc(nameOf(r))}</span>${has(r.description) ? `<small>${esc(text(r.description, 260))}</small>` : ''}</td><td class="shx-wide">${esc(howOf(r))}${has(r.field) ? `<small>${esc(text(r.field, 80))}: ${esc(text(r.matched_value, 120))}</small>` : ''}</td><td>${esc(O.some(uniq(copiesOf(r).map(repoOf)), 3))}</td><td>${cell(text(r.author, 80))}</td><td class="cap-time">${cell(text(r.date, 20))}</td></tr>`,
            detail: r => rows([['Family', text(r.family, 120)], ['Tags', list(r.tags).map(t => text(t, 40)).join(', ')], ['Validation', validOf(r)], ['Reference', L.web(r.reference) ? { html: L.anchor(r.reference, r.reference) } : text(r.reference, 300)], ['License and sharing', r.rights ? { html: M.yaraRightsHtml(r.rights) } : text(r.tlp, 20)], ['Problems', list(r.errors).map(e => text(plain(e).message || e, 200)).join(' ')]]) + preview(r) });
        const invalid = items.filter(r => r.valid === false);
        return L.cards([
            ['Overview & Index Status', 'code', rows([['Matching rules', count(items.length, 'rule')], ['Repositories', repos.length], ['Same rule in several repositories', repeated || '']]) + note('These rules name the searched value. No file was scanned, so this is no detection.') + `<h5 class="shx-head">Rule index</h5>${L.dataset(data, 'Rules in the index', items.length, data.total, [['Not in the index yet', waiting.join(', ')]])}`],
            ['Matching Rules', 'code', table],
            ['Match Type & Metadata', 'label', O.folded(['Match', 'Loaded rules'], hows, ([name, n]) => `<tr><td>${esc(name)}</td><td>${n}</td></tr>`, 'kinds') + note('Hash reference: the author names this file in the metadata. It does not show that the rule still matches the file.')],
            ['Repository Provenance', 'account_tree', O.folded(['Rule', 'Repository', 'File'], items.flatMap(r => copiesOf(r).map(c => [r, c])), ([r, c]) => `<tr><td class="shx-wide vtr-mono">${esc(nameOf(r))}</td><td>${esc(repoOf(c))}</td><td class="shx-wide vtr-mono">${cell(text(c.file, 300))}</td></tr>`, 'places') + (repeated ? note('Collections copy rules from each other. The same rule in several of them counts once.') : '')],
            ['Validation Status', 'verified_user', O.folded(['State', 'Loaded rules'], L.tagsOf(items, r => [validOf(r)]), ([name, n]) => `<tr><td>${esc(name)}</td><td>${n}</td></tr>`, 'states') + (invalid.length ? note(`YARA-X does not compile ${invalid.length === 1 ? 'one rule' : `${invalid.length} rules`}. Open the rule for the reason.`) : '')]]);
    }
    window.IocLocalYara = { sections };
})();

/**
 * URLhaus results: a reported URL with the files it delivered, or a file with the URLs that delivered it. Shared parts are in ioc-observations.js.
 * Reported addresses are shown defanged and never as links. Nothing here sends a request or offers a download.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, table, external, list, plain, has, count, sentence } = window.IocVirusTotal.ui;
    const { cell, copied, note, muted, time, grid, uniq, cleanUrl, pivot, wrap, some } = O, text = v => O.flat(v).slice(0, 2000), NAME = 'URLhaus';
    const STATUS = { online: ['high', 'Online'], offline: ['neutral', 'Offline'], unknown: ['neutral', 'Unknown'] }, known = v => v in STATUS ? v : 'unknown';
    const status = v => M.badge(...STATUS[known(v)], v === 'offline' ? 'URLhaus saw no payload when it checked last. This does not make the address safe.' : v === 'online' ? 'URLhaus saw a payload when it checked last.' : 'URLhaus does not state whether the address is active.');
    const reference = v => /^https:\/\/urlhaus\.abuse\.ch\/(url|browse|host)\//.test(text(v)) ? external(text(v), 'Record at URLhaus') : '';
    const family = v => text(v) ? `<a href="#" class="pivot-keyword-link" data-kw="${esc(text(v))}" data-kwtype="malware_family">${esc(text(v))}</a>` : '';
    const defang = v => { const url = cleanUrl(v); return url ? { html: `${esc(M.defangIoc(url))} ${window.IocVirusTotal.ui.copyBtn(M.defangIoc(url), 'defanged URL')}` } : ''; };
    const scan = f => { const v = plain(f.virustotal); return text(v.result) || (has(v.percent) ? `${v.percent}%` : ''); };
    const stamp = v => { const m = /^(\d{4}-\d\d-\d\d)(?:[ T](\d\d:\d\d:\d\d))?/.exec(text(v)); return m ? m[2] ? `${m[1]}T${m[2]}Z` : m[1] : ''; };

    /** Older lookups. Their files have no hashes, because MANTIS read them under wrong names. */
    function older(d) {
        const file = f => ({ sha256: text(f.sha256), md5: text(f.md5), filename: text(f.filename), file_type: text(f.file_type), size: /^\d+$/.test(text(f.file_size)) ? Number(f.file_size) : null, signature: text(f.signature), first_seen: stamp(f.firstseen || f.first_seen), last_seen: stamp(f.lastseen || f.last_seen), virustotal: { result: text(f.vt_result), percent: f.virustotal_percent } });
        const host = url => /^\w+:\/\/([^/:?#]+)/.exec(cleanUrl(url))?.[1] || '';
        if (d.sha256) return { file: file(d), urls: list(d.urls).map(plain).map(u => ({ url: u.url, host: host(u.url), status: u.status, first_seen: stamp(u.date_added) })), old: true };
        return { record: { url: d.url, host: host(d.url), status: d.status, threat: d.threat, reporter: d.reporter, date_added: stamp(d.first_seen), last_online: stamp(d.last_seen) }, tags: list(d.tags), payloads: list(d.payloads).map(plain).map(file), old: true };
    }
    const unique = (items, key) => [...new Map(items.map(x => [key(x), x])).values()];
    const takedown = s => !has(s) ? '' : s < 3600 ? count(Math.round(s / 60), 'minute') : s < 172800 ? count(Math.round(s / 3600), 'hour') : count(Math.round(s / 86400), 'day');

    function overview(data, n) {
        const r = plain(n.record), f = plain(n.file), files = list(n.payloads), urls = list(n.urls), names = uniq([text(f.signature), ...files.map(p => text(p.signature))]), online = urls.filter(u => u.status === 'online').length;
        return rows([['Status at URLhaus', r.url ? { html: status(r.status) } : ''], ['Threat', sentence(text(r.threat))], ['Malware signatures', some(names, 6)], ['Loaded files', r.url ? files.length.toLocaleString() : ''], ['Loaded URLs', f.sha256 || f.md5 ? `${urls.length.toLocaleString()}${has(n.url_total) && n.url_total > urls.length ? ` of ${Number(n.url_total).toLocaleString()} known to URLhaus` : ''}` : ''], ['Online among them', urls.length ? String(online) : ''],
            ['First reported', time(r.date_added || f.first_seen)], ['Last online', time(r.last_online)], ['Last seen', time(f.last_seen)], ['Collected by MANTIS', O.collected(data)]])
            + note('URLhaus collects reports of addresses that delivered malware. Offline, unknown or missing does not mean that an address or file is safe.') + (n.limit ? note(`URLhaus sends at most ${n.limit} entries, so more can exist.`) : '');
    }
    const facts = f => rows([['File name', text(f.filename)], ['File type', text(f.file_type)], ['Type found by Magika', text(f.magika)], ['Size', has(f.size) ? M.formatBytes(f.size) : ''], ['SHA-256', f.sha256 ? { html: `${pivot(text(f.sha256), 'hash')} ${window.IocVirusTotal.ui.copyBtn(text(f.sha256), 'SHA-256')}` } : '', true], ['MD5', copied(text(f.md5), 'MD5'), true], ['Imphash', copied(text(f.imphash), 'imphash'), true], ['ssdeep', copied(text(f.ssdeep), 'ssdeep'), true], ['TLSH', copied(text(f.tlsh), 'TLSH'), true],
        ['Signature of URLhaus', f.signature ? { html: family(f.signature) } : ''], ['Detections at VirusTotal', scan(f) ? `${scan(f)}, as URLhaus stored it` : ''], ['First seen', time(f.first_seen)], ['Last seen', time(f.last_seen)]]);
    const newest = pick => (a, b) => text(pick(b)).localeCompare(text(pick(a)));
    function payloads(id, files) {
        return grid(`${id}|files`, files, { heads: ['File', 'Type', 'Size', 'Signature', 'VirusTotal', 'First seen'], many: 'files', always: true, detail: facts, text: f => [f.filename, f.file_type, f.signature, f.sha256, f.md5].map(text).join(' '), filters: [{ key: 'type', label: 'File types', of: f => text(f.file_type) || 'Not stated' }, { key: 'signature', label: 'Signatures', of: f => text(f.signature) || 'None' }],
            sort: { newest: ['Newest first', newest(f => f.first_seen)], name: ['File name', (a, b) => text(a.filename).localeCompare(text(b.filename))], size: ['Largest first', (a, b) => (b.size ?? -1) - (a.size ?? -1)] },
            row: (f, toggle) => `<tr><td class="shx-wide"><span class="uhs-file">${toggle}<span>${esc(text(f.filename)) || muted('No name')}${f.sha256 ? `<small class="vtr-mono">${esc(text(f.sha256).slice(0, 16))}…</small>` : ''}</span></span></td><td>${cell(text(f.file_type))}</td><td class="shx-time">${has(f.size) ? M.formatBytes(f.size) : muted('Not stated')}</td><td>${family(f.signature) || muted('None')}</td><td>${cell(scan(f))}</td><td class="shx-time">${cell(time(f.first_seen))}</td></tr>` });
    }
    function delivery(id, urls) {
        return grid(`${id}|urls`, urls, { heads: ['Address', 'Status', 'First seen', 'Last seen', 'File name', 'Reference'], many: 'URLs', always: true, text: u => [cleanUrl(u.url), u.host, u.filename].map(text).join(' '), filters: [{ key: 'status', label: 'Statuses', of: u => STATUS[known(u.status)][1] }],
            sort: { newest: ['Newest first', newest(u => u.first_seen)], oldest: ['Oldest first', (a, b) => text(a.first_seen).localeCompare(text(b.first_seen))], host: ['Host', (a, b) => text(a.host).localeCompare(text(b.host))] },
            row: u => `<tr><td class="shx-wide vtr-mono">${esc(M.defangIoc(cleanUrl(u.url)))}<small>Host: ${esc(M.defangIoc(text(u.host))) || 'not stated'}</small></td><td>${status(u.status)}</td><td class="shx-time">${cell(time(u.first_seen))}</td><td class="shx-time">${cell(time(u.last_seen))}</td><td>${cell(text(u.filename))}</td><td>${reference(u.reference) || muted('None')}</td></tr>` });
    }
    /** A host with its reported URLs. Prepared with synthetic answers: no lookup asks URLhaus about a host yet. */
    function hostParts(data, n) {
        const h = plain(n.host), urls = list(n.host_urls).map(plain), tally = of => { const all = new Map(); urls.forEach(u => of(u).filter(Boolean).forEach(v => all.set(v, (all.get(v) || 0) + 1))); return [...all].sort((a, b) => b[1] - a[1]); };
        const dates = urls.map(u => text(u.date_added)).filter(Boolean).sort(), online = urls.filter(u => u.status === 'online').length, total = has(n.url_total) ? Number(n.url_total) : urls.length, threats = tally(u => [sentence(text(u.threat))]), tags = tally(u => list(u.tags).map(text));
        const top = rows([['Host', copied(M.defangIoc(text(h.name)), 'host'), true], ['Malware URLs known to URLhaus', total.toLocaleString()], ['Loaded URLs', urls.length.toLocaleString()], ['Online among them', String(online)], ['Host first seen', time(h.first_seen)], ['Newest loaded report', time(dates[dates.length - 1])], ['Reference', reference(h.reference) ? { html: reference(h.reference) } : ''], ['Collected by MANTIS', O.collected(data)]])
            + note(online ? 'URLhaus saw a payload on at least one of these URLs when it checked last.' : 'None of the loaded URLs was online when URLhaus checked last. These are past reports and no statement about the host today.') + note('A shared or compromised host can also serve harmless content. A report about one URL does not cover the whole host.') + (total > urls.length ? note(`URLhaus sends the ${count(urls.length, 'newest URL')} only, so counts by class cover the loaded URLs.`) : '');
        const kinds = (threats.length ? `<h5 class="shx-head">Threat classes</h5>${O.folded(['Class', 'Loaded URLs'], threats, ([name, c]) => `<tr><td>${esc(name)}</td><td>${c}</td></tr>`, 'classes')}` : '') + (tags.length ? `<h5 class="shx-head">Tags of reporters</h5>${O.folded(['Tag', 'Loaded URLs'], tags, ([name, c]) => `<tr><td>${esc(name)}</td><td>${c}</td></tr>`, 'tags')}` : '');
        const table = grid(`urlhaus|host|${text(h.name)}|${text(data.collected_at)}|${urls.length}`, urls, { heads: ['Address', 'Status', 'Date added', 'Threat', 'Until takedown', 'Reference'], many: 'URLs', always: true, text: u => [cleanUrl(u.url), u.threat, u.reporter, ...list(u.tags)].map(text).join(' '), filters: [{ key: 'status', label: 'Statuses', of: u => STATUS[known(u.status)][1] }, { key: 'tag', label: 'Tags', of: u => list(u.tags).map(text) }],
            sort: { newest: ['Newest first', newest(u => u.date_added)], oldest: ['Oldest first', (a, b) => text(a.date_added).localeCompare(text(b.date_added))] }, detail: u => rows([['Reporter', text(u.reporter)], ['Tags', list(u.tags).map(text).join(', ')], ['Reported to the hosting provider', sentence(text(u.reported_to_host))]]),
            row: (u, toggle) => `<tr><td class="shx-wide vtr-mono">${toggle}${esc(M.defangIoc(cleanUrl(u.url)))}</td><td>${status(u.status)}</td><td class="shx-time">${cell(time(u.date_added))}</td><td>${cell(sentence(text(u.threat)))}</td><td class="shx-time">${cell(takedown(u.takedown_seconds))}</td><td>${reference(u.reference) || muted('None')}</td></tr>` });
        return [['Host Overview', 'public', top], ['Threat Classes & Tags', 'label', kinds], ['Reported Malware URLs', 'history', table]];
    }
    const LISTS = { 'not listed': 'Not listed', listed: 'Listed', spammer_domain: 'Domain of a spammer', phishing_domain: 'Phishing domain', botnet_cc_domain: 'Botnet command server', abused_legit_spam: 'Compromised site used for spam', abused_legit_malware: 'Compromised site used for malware', abused_legit_phishing: 'Compromised site used for phishing', abused_legit_botnetcc: 'Compromised site used as a command server', abused_redirector: 'Abused redirector or link shortener' };

    const blocklists = n => { const lists = list(n.blocklists).map(plain); return lists.length ? table(['Blocklist', 'Answer stored by URLhaus'], lists.map(b => `<tr><td>${esc(text(b.name))}</td><td>${esc(LISTS[text(b.value).toLowerCase()] || text(b.value))}</td></tr>`).join('')) + note('Not listed is no sign that the address is safe.') : ''; };

    function sections(source) {
        const data = plain(source), errors = window.IocSilentPush.errors;
        if (data.error) return wrap([['Provider Access & Errors', 'warning', errors([data], NAME)]]);
        const raw = 'normalized' in data ? plain(data.normalized) : older(data), r = plain(raw.record), f = plain(raw.file);
        const n = { ...raw, payloads: unique(list(raw.payloads).map(plain), p => text(p.sha256) || text(p.md5) ? [p.sha256, p.md5, p.filename, p.first_seen].join('|') : JSON.stringify(p)), urls: unique(list(raw.urls).map(plain), u => [u.id, u.url, u.first_seen, u.filename].join('|')) };
        const blocked = blocklists(n);
        if (plain(n.host).name) return wrap([...hostParts(data, n), ['Blocklist Information', 'shield', blocked]]);
        if (raw.old ? !(r.status || r.threat || n.payloads.length || n.urls.length || f.file_type) : !(r.url || f.sha256 || f.md5)) return [];
        const id = `urlhaus|${text(r.id) || cleanUrl(r.url) || text(f.sha256)}|${text(data.collected_at)}|${n.payloads.length}|${n.urls.length}`, tags = uniq(list(n.tags).map(text)), names = uniq([text(f.signature), ...n.payloads.map(p => text(p.signature))]);
        const record = r.url ? rows([['Reported URL', defang(r.url), true], ['Host', M.defangIoc(text(r.host)), true], ['Status', { html: status(r.status) }], ['Threat', sentence(text(r.threat))], ['Reporter', text(r.reporter)], ['Reported to the hosting provider', sentence(text(r.reported_to_host))], ['Date added', time(r.date_added)], ['Last online', time(r.last_online)], ['Time until takedown', takedown(r.takedown_seconds)], ['Record ID', text(r.id), true], ['Reference', reference(r.reference) ? { html: reference(r.reference) } : '']]) : '';
        const labels = (tags.length ? `<h5 class="shx-head">Tags of URLhaus</h5><div class="vtr-tags">${tags.map(t => `<span class="vtr-tag">${esc(t)}</span>`).join('')}</div>` : '') + (names.length ? `<h5 class="shx-head">Malware signatures of URLhaus</h5><p class="vtr-note">${names.map(family).join(', ')}</p>${note('URLhaus assigned these signatures to the files. They are separate from the detections at VirusTotal.')}` : '');
        return wrap([['Overview', 'public', overview(data, n)], ['Reported URL Information', 'link_off', record], ['File Information', 'description', f.sha256 || f.md5 ? facts(f) : ''], ['Threat Tags & Malware Associations', 'label', labels], ['Associated Payloads', 'inventory_2', payloads(id, n.payloads)], ['Historical URL Observations', 'history', delivery(id, n.urls)], ['Blocklist Information', 'shield', blocked]]);
    }
    window.IocUrlhaus = { sections };
})();

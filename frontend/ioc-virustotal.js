/**
 * VirusTotal results of an IOC lookup: file sections, engine categories, matched rules, relations and comments.
 * Everything shown here is what VirusTotal reported. Nothing is corrected, and missing values stay missing.
 */
(() => {
    const M = window.MantisUtils, esc = M.escapeHtml, icon = M.icon;
    const list = value => Array.isArray(value) ? value : [];
    const plain = value => value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    const has = value => value !== undefined && value !== null && value !== '';
    const when = seconds => Number(seconds) > 0 ? window.IocSearch.dateTime(Number(seconds) * 1000) : '';
    const count = (n, one, many = `${one}s`) => `${Number(n).toLocaleString()} ${n === 1 ? one : many}`;
    const sentence = text => { const s = String(text).replace(/[_-]+/g, ' ').trim(); return s.charAt(0).toUpperCase() + s.slice(1); };
    const external = (url, label) => M.safeUrl(url) ? `<a href="${esc(M.safeUrl(url))}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>` : '';
    const copyBtn = (value, label) => `<button type="button" class="sgm-icon-btn" data-vt-act="copy" data-value="${esc(value)}" title="Copy ${esc(label)}" aria-label="Copy ${esc(label)}">${icon('content_copy')}</button>`;
    const btn = (act, label, attrs = '') => `<button type="button" class="sigma-btn-secondary hd-small" data-vt-act="${act}" ${attrs}>${esc(label)}</button>`;
    const more = (title, body, note = '', open = false) => `<details class="vtr-more"${open ? ' open' : ''}><summary>${esc(title)}${note ? ` <span>${esc(note)}</span>` : ''}</summary><div>${body}</div></details>`;
    const rows = pairs => {
        const shown = pairs.filter(([, value]) => has(value));
        return shown.length ? `<dl class="vtr-facts">${shown.map(([label, value, mono]) => `<div><dt>${esc(label)}</dt><dd${mono ? ' class="vtr-mono"' : ''}>${value?.html ?? M.countryFact(label, value)}</dd></div>`).join('')}</dl>` : '';
    };
    const table = (heads, body) => `<div class="hd-table-wrap"><table class="hd-table vtr-table"><thead><tr>${heads.map(h => `<th scope="col">${esc(h)}</th>`).join('')}</tr></thead><tbody>${body}</tbody></table></div>`;

    /** Any value as readable text: objects become label and value pairs, never serialized JSON. */
    function readable(value, depth = 0) {
        if (!has(value)) return '';
        if (typeof value === 'boolean') return value ? 'Yes' : 'No';
        if (typeof value !== 'object') return M.safeUrl(value) && /^https?:/i.test(value) ? external(value, 'Open link') : `<span>${esc(value)}</span>`;
        if (Array.isArray(value)) {
            if (value.every(v => typeof v !== 'object')) return esc(value.join(', '));
            const items = value.map(v => `<li>${readable(v, depth + 1)}</li>`);
            return `<ul class="vtr-names">${items.slice(0, 15).join('')}</ul>${items.length > 15 ? more('More entries', `<ul class="vtr-names">${items.slice(15, 300).join('')}</ul>`, String(items.length - 15)) : ''}`;
        }
        return depth > 4 ? '' : rows(Object.entries(value).map(([k, v]) => [sentence(k), has(v) && !(Array.isArray(v) && !v.length) ? { html: readable(v, depth + 1) } : '']));
    }

    // ---- Engine categories ----

    /** Every category VirusTotal documents, with the filter it belongs to. An unknown category never counts as "undetected". */
    const CATEGORIES = {
        malicious: ['malicious', 'Malicious', 'critical'],
        suspicious: ['suspicious', 'Suspicious', 'medium'],
        undetected: ['clear', 'Undetected', 'neutral'],
        harmless: ['clear', 'Harmless', 'valid'],
        clean: ['clear', 'Harmless', 'valid'],
        timeout: ['none', 'Timeout', 'neutral'],
        'confirmed-timeout': ['none', 'Confirmed timeout', 'neutral'],
        failure: ['none', 'Failure', 'neutral'],
        'type-unsupported': ['none', 'Unsupported type', 'neutral'],
    };
    const categoryOf = key => CATEGORIES[key] || ['none', sentence(key || 'No category'), 'neutral'];

    /** Counts engines by category. The engine list is counted when there is one, so filters, cards and totals always agree. */
    function tally(attr) {
        const results = plain(attr.last_analysis_results || attr.results), stats = plain(attr.last_analysis_stats || attr.stats);
        const engines = Object.entries(results).filter(([, e]) => e && typeof e === 'object').map(([key, e]) => ({
            name: String(e.engine_name || key), result: has(e.result) ? String(e.result) : '', category: String(e.category || '').toLowerCase(),
            version: e.engine_version || '', update: e.engine_update || '' }));
        const byCategory = {};
        if (engines.length) engines.forEach(e => { byCategory[e.category] = (byCategory[e.category] || 0) + 1; });
        else Object.entries(stats).forEach(([key, n]) => { if (Number(n) > 0) byCategory[key] = Number(n); });
        const groups = { malicious: 0, suspicious: 0, clear: 0, none: 0 };
        Object.entries(byCategory).forEach(([key, n]) => { groups[categoryOf(key)[0]] += n; });
        const completed = groups.malicious + groups.suspicious + groups.clear;
        const open = Object.entries(byCategory).filter(([key]) => categoryOf(key)[0] === 'none').map(([key, n]) => `${n} ${categoryOf(key)[1].toLowerCase()}`);
        const differs = engines.length > 0 && Object.keys(stats).some(key => Number(stats[key] || 0) !== (byCategory[key] || 0));
        return { ...groups, byCategory, engines, completed, total: completed + groups.none, open, differs };
    }

    const ratioTip = t => `${t.malicious} of the ${t.completed} engines with a completed verdict reported this as malicious.${t.none ? ` ${count(t.none, 'more engine')} gave no verdict (${t.open.join(', ')}) and ${t.none === 1 ? 'is' : 'are'} not part of the ratio.` : ''} The ratio alone is not a verdict.`;
    const bar = t => t.completed ? `<div class="vt-ratio-bar" role="img" aria-label="${t.malicious} malicious, ${t.suspicious} suspicious, ${t.clear} no detection" title="${t.malicious} malicious, ${t.suspicious} suspicious, ${t.clear} no detection">
        ${[['mal', t.malicious], ['susp', t.suspicious], ['undet', t.clear]].map(([key, n]) => n ? `<div class="vt-ratio-seg ${key}" style="width:${n / t.completed * 100}%"></div>` : '').join('')}</div>` : '';

    /** Filters, search and engine cards. */
    function engineList(t) {
        if (!t.engines.length) return `<p class="vtr-note">${t.total ? 'VirusTotal returned totals but no results of single engines.' : 'VirusTotal has no engine results for this indicator.'}</p>`;
        const order = ['malicious', 'suspicious', 'clear', 'none'];
        const engines = [...t.engines].sort((a, b) => order.indexOf(categoryOf(a.category)[0]) - order.indexOf(categoryOf(b.category)[0]) || a.name.localeCompare(b.name));
        const start = t.malicious ? 'malicious' : t.suspicious ? 'suspicious' : 'all';
        const filters = [['malicious', 'Detections', t.malicious], ['suspicious', 'Suspicious', t.suspicious], ['clear', 'No Detection', t.clear, 'Undetected or harmless'],
            ['none', 'No Verdict', t.none, `Timeouts, failures and unsupported file types${t.open.length ? `: ${t.open.join(', ')}` : ''}`], ['all', 'All Engines', t.total]];
        return `<div class="vtr-engines" data-filter="${start}">
            <div class="vt-engine-controls">
                <div class="vt-engine-filters" role="group" aria-label="Filter engines">${filters.map(([key, label, n, tip]) => `<button type="button" class="vt-filter-btn${key === start ? ' active' : ''}" data-vt-act="engines" data-filter="${key}" aria-pressed="${key === start}"${tip ? ` title="${esc(tip)}"` : ''}>${label} (${n})</button>`).join('')}</div>
                <input type="search" class="vt-engine-search" data-vt-search="engines" placeholder="Search engines or results" aria-label="Search engines">
            </div>
            <div class="vt-engine-grid">${engines.map(e => {
                const [group, label, tone] = categoryOf(e.category);
                return `<div class="vt-engine-chip" data-group="${group}" data-search="${esc(`${e.name} ${e.result} ${label}`.toLowerCase())}"${start === 'all' || start === group ? '' : ' hidden'}>
                    <div class="vt-engine-chip-top"><span class="vt-engine-name" title="${esc([e.name, e.version && `Version ${e.version}`, e.update && `Updated ${e.update}`].filter(Boolean).join('\n'))}">${esc(e.name)}</span>${M.badge(tone, label)}</div>
                    <div class="vt-engine-result-label" title="${esc(e.result)}">${esc(e.result || 'No label')}</div></div>`;
            }).join('')}</div>
            <p class="vtr-note" data-vt-none hidden>No engine matches this filter.</p>
            ${t.differs ? '<p class="vtr-note">The totals in the VirusTotal summary differ from its engine list. The counts here follow the list.</p>' : ''}</div>`;
    }
    function filterEngines(box) {
        const query = box.querySelector('[data-vt-search]').value.trim().toLowerCase();
        let shown = 0;
        box.querySelectorAll('.vt-engine-chip').forEach(chip => {
            chip.hidden = !((box.dataset.filter === 'all' || chip.dataset.group === box.dataset.filter) && (!query || chip.dataset.search.includes(query)));
            if (!chip.hidden) shown += 1;
        });
        box.querySelector('[data-vt-none]').hidden = shown > 0;
    }

    // ---- File sections ----

    const guiUrl = (hash, tab = '') => `https://www.virustotal.com/gui/file/${encodeURIComponent(hash)}${tab ? `/${tab}` : ''}`;
    const hashOf = vt => { const a = plain(vt.data?.attributes); return String(a.sha256 || a.sha1 || a.md5 || vt.data?.id || ''); };
    const nameOf = attr => attr.meaningful_name || list(attr.names)[0] || '';

    function overview(vt) {
        const attr = vt.data.attributes, t = tally(attr), hash = hashOf(vt), votes = plain(attr.total_votes), tags = list(attr.tags);
        const label = plain(attr.popular_threat_classification).suggested_threat_label, rep = attr.reputation;
        const tag = x => `<span class="vtr-tag">${esc(x)}</span>`;
        return `<div class="vtr-head">
                <div><strong class="vtr-name">${esc(nameOf(attr) || 'No filename reported')}</strong>
                    <span>${esc([attr.type_description, has(attr.size) ? M.formatBytes(attr.size) : ''].filter(Boolean).join(', ') || 'File type not reported')}</span></div>
                <div class="vtr-actions">
                    <a class="sigma-btn-secondary hd-small" href="${esc(guiUrl(hash))}" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} Open in VirusTotal</a>
                    <button type="button" class="sigma-btn-secondary hd-small" data-vt-act="download" data-hash="${esc(hash)}" title="Requires a VirusTotal Premium API key. The file is never opened.">${icon('download')} Download Sample</button></div>
            </div>
            <div class="vtr-ratio" title="${esc(ratioTip(t))}"><b class="${t.malicious ? 'is-bad' : t.suspicious ? 'is-warn' : ''}">${t.completed ? `${t.malicious} / ${t.completed}` : 'Not analyzed'}</b>
                <span>${t.completed ? `engines reported this file as malicious${t.suspicious ? `, ${t.suspicious} as suspicious` : ''}` : 'VirusTotal has no completed engine verdict'}${t.none ? `<small>${esc(`${count(t.none, 'more engine')} gave no verdict`)}</small>` : ''}</span></div>
            ${rows([
                ['Suggested threat label', label ? { html: `${esc(label)} <small>Not a confirmed family</small>` } : ''],
                ['Community reputation', has(rep) ? { html: `<span class="${rep < 0 ? 'is-bad' : rep > 0 ? 'is-good' : ''}">${esc(rep)}</span>${has(votes.malicious) || has(votes.harmless) ? ` <small>${esc(`${votes.harmless || 0} harmless, ${votes.malicious || 0} malicious votes`)}</small>` : ''}` } : ''],
                ['Last analysis', when(attr.last_analysis_date)], ['First submission', when(attr.first_submission_date)], ['Last submission', when(attr.last_submission_date)],
                ['Submissions', has(attr.times_submitted) ? `${Number(attr.times_submitted).toLocaleString()}${has(attr.unique_sources) ? ` from ${count(attr.unique_sources, 'source')}` : ''}` : ''],
            ])}
            ${tags.length ? `<div class="vtr-tags" aria-label="VirusTotal tags">${tags.slice(0, 12).map(tag).join('')}${tags.length > 12 ? `<details><summary>${tags.length - 12} more</summary>${tags.slice(12).map(tag).join('')}</details>` : ''}</div>` : ''}`;
    }

    const detections = attr => {
        const t = tally(attr);
        return `${t.completed ? `<p class="vtr-note">${esc(ratioTip(t))}</p>${bar(t)}` : ''}${engineList(t)}`;
    };

    /** Any object as facts: short values as rows, everything else as named values on demand. */
    function facts(object, skip = []) {
        const pairs = [], nested = [];
        Object.entries(plain(object)).forEach(([key, value]) => {
            if (skip.includes(key) || !has(value) || (typeof value === 'object' && !Object.keys(value).length)) return;
            if (typeof value !== 'object') pairs.push([sentence(key), /date|timestamp/.test(key) && Number(value) > 1e8 ? when(value) : String(value)]);
            else if (Array.isArray(value) && value.length <= 20 && value.every(x => typeof x !== 'object')) pairs.push([sentence(key), value.join(', ')]);
            else nested.push(more(sentence(key), readable(value), String(Array.isArray(value) ? value.length : Object.keys(value).length)));
        });
        return rows(pairs) + nested.join('');
    }

    function peFacts(pe) {
        const sections = list(pe.sections), imports = list(pe.import_list);
        return rows([['Compilation timestamp', when(pe.timestamp)], ['Machine type', pe.machine_type], ['Entry point', has(pe.entry_point) ? `0x${Number(pe.entry_point).toString(16)}` : '', true],
            ['Imphash', pe.imphash, true], ['Rich header hash', pe.rich_pe_header_hash, true]])
            + (sections.length ? more('Sections', table(['Name', 'Virtual size', 'Raw size', 'Entropy', 'MD5'], sections.map(s => `<tr><td class="vtr-mono">${esc(s.name || '')}</td><td>${has(s.virtual_size) ? M.formatBytes(s.virtual_size) : ''}</td><td>${has(s.raw_size) ? M.formatBytes(s.raw_size) : ''}</td><td>${esc(s.entropy ?? '')}</td><td class="vtr-mono">${esc(s.md5 || '')}</td></tr>`).join('')), String(sections.length)) : '')
            + (imports.length ? more('Imports', imports.map(lib => more(lib.library_name || 'Unnamed library', `<p class="vtr-mono">${esc(list(lib.imported_functions).join(', '))}</p>`, count(list(lib.imported_functions).length, 'function'))).join(''), count(imports.length, 'library', 'libraries')) : '')
            + facts(pe, ['timestamp', 'machine_type', 'entry_point', 'imphash', 'rich_pe_header_hash', 'sections', 'import_list']);
    }

    function signature(sig) {
        const state = String(sig.verified || '');
        return rows([['Status', { html: M.badge(state === 'Signed' ? 'valid' : 'neutral', state || 'Not reported') }], ['Product', sig.product], ['Description', sig.description], ['Original name', sig['original name'] || sig.original_name],
            ['Signers', sig.signers], ['Signing date', sig['signing date']], ['Copyright', sig.copyright]])
            + facts(sig, ['verified', 'product', 'description', 'original name', 'original_name', 'signers', 'signing date', 'copyright']);
    }

    function details(attr) {
        const hashes = [['MD5', attr.md5], ['SHA-1', attr.sha1], ['SHA-256', attr.sha256]].filter(([, v]) => v);
        const fuzzy = [['SSDEEP', attr.ssdeep], ['TLSH', attr.tlsh], ['Vhash', attr.vhash], ['Imphash', plain(attr.pe_info).imphash], ['Authentihash', attr.authentihash], ['Permhash', attr.permhash], ['Telfhash', attr.telfhash], ['Symhash', attr.symhash]].filter(([, v]) => v);
        const hashRow = ([label, value]) => `<div class="vtr-hash"><span>${label}</span><code>${esc(value)}</code>${copyBtn(value, label)}</div>`;
        const names = list(attr.names).filter(n => n !== attr.meaningful_name), ptc = plain(attr.popular_threat_classification);
        const trid = list(attr.trid).map(x => `${x.file_type || 'Unknown'}${has(x.probability) ? ` (${x.probability}%)` : ''}`);
        const votes = key => list(ptc[key]).map(x => `${x.value} (${count(x.count, 'engine')})`).join(', ');
        const extra = [
            ['Digital signature', attr.signature_info, signature], ['Portable executable', attr.pe_info, peFacts], ['ELF', attr.elf_info], ['Mach-O', attr.macho_info], ['Office document', attr.office_info],
            ['OpenXML document', attr.openxml_info], ['PDF document', attr.pdf_info], ['RTF document', attr.rtf_info], ['Archive', attr.bundle_info], ['Android package', attr.androguard], ['.NET assembly', attr.dot_net_assembly],
            ['Shortcut', attr.lnk_info], ['Packers', attr.packers], ['Detect It Easy', attr.detectiteasy], ['ExifTool', attr.exiftool],
        ].filter(([, value]) => value && typeof value === 'object' && Object.keys(value).length)
            .map(([title, value, render]) => more(title, render ? render(plain(value)) : Array.isArray(value) ? value.map(x => facts(x)).join('') : facts(value), '', title === 'Digital signature' || !Object.values(value).some(v => v && typeof v === 'object') && Object.keys(value).length <= 6)).join('');
        return `${hashes.length ? `<div class="vtr-hashes">${hashes.map(hashRow).join('')}</div>` : ''}
            ${fuzzy.length ? more('Similarity and structure hashes', `<div class="vtr-hashes">${fuzzy.map(hashRow).join('')}</div>`, String(fuzzy.length), true) : ''}
            <h4>File characteristics</h4>
            ${rows([['Filename', nameOf(attr)], ['Size', has(attr.size) ? `${M.formatBytes(attr.size)}${attr.size >= 1024 ? ` (${Number(attr.size).toLocaleString()} bytes)` : ''}` : ''],
                ['Type reported by VirusTotal', attr.type_description], ['Extension', attr.type_extension], ['Type tags', list(attr.type_tags).join(', ')], ['Magic', attr.magic], ['TrID', trid.join(', ')], ['Magika', attr.magika],
                ['File created', when(attr.creation_date)], ['First seen in the wild', when(attr.first_seen_itw_date)], ['First submission', when(attr.first_submission_date)], ['Last submission', when(attr.last_submission_date)],
                ['Last analysis', when(attr.last_analysis_date)], ['Submissions', has(attr.times_submitted) ? Number(attr.times_submitted).toLocaleString() : ''],
                ['Suggested categories', votes('popular_threat_category')], ['Suggested names', votes('popular_threat_name')]])}
            <p class="vtr-note">VirusTotal, Magic, TrID and Magika identify the type independently, so they can disagree. Creation dates come from the file and can be forged.</p>
            ${names.length ? more('Other known filenames', `<ul class="vtr-names">${names.map(n => `<li>${esc(n)}</li>`).join('')}</ul>`, String(names.length)) : ''}
            ${extra}`;
    }

    const VERDICTS = { malicious: ['critical', 'Malicious'], suspicious: ['medium', 'Suspicious'], harmless: ['valid', 'Harmless'], undetected: ['neutral', 'Undetected'] };
    function sandboxes(attr, hash) {
        const verdicts = Object.entries(plain(attr.sandbox_verdicts));
        if (!verdicts.length) return '<p class="vtr-note">VirusTotal reported no sandbox verdicts for this file.</p>';
        const body = verdicts.map(([name, v]) => {
            const s = plain(v), [tone, label] = VERDICTS[s.category] || ['neutral', s.category ? sentence(s.category) : 'Unknown'];
            const date = when(s.analysis_date || s.date);
            return `<tr><td><strong>${esc(s.sandbox_name || name)}</strong></td><td>${M.badge(tone, label)}</td><td>${has(s.confidence) ? `${esc(s.confidence)}%` : ''}</td><td>${esc([...list(s.malware_classification), ...list(s.malware_names)].join(', '))}</td>${verdicts.some(([, x]) => x?.analysis_date || x?.date) ? `<td>${esc(date)}</td>` : ''}</tr>`;
        }).join('');
        const dated = verdicts.some(([, x]) => x?.analysis_date || x?.date);
        return `<p class="vtr-note">Verdicts of third-party sandboxes as reported by VirusTotal. MANTIS did not run this file. ${external(guiUrl(hash, 'behavior'), 'Open behavior reports')}</p>
            ${table(['Sandbox', 'Verdict', 'Confidence', 'Classification', ...(dated ? ['Date'] : [])], body)}`;
    }

    /** Matched rules of all kinds in one shape. */
    function matchedRules(attr) {
        const context = value => list(value).map(x => plain(x).values || x).filter(x => x && Object.keys(x).length);
        return [
            { key: 'yara', title: 'YARA', rules: list(attr.crowdsourced_yara_results).map(r => ({ name: r.rule_name, shown: M.yaraDisplayName(r.rule_name), description: r.description, author: r.author, set: r.ruleset_name, source: r.source, url: r.source,
                note: r.match_in_subfile ? 'Matched in a file inside this file' : '', date: when(r.match_date) })) },
            { key: 'sigma', title: 'Sigma', rules: list(attr.sigma_analysis_results).map(r => ({ name: r.rule_title, shown: r.rule_title, description: r.rule_description, author: r.rule_author, set: r.rule_source, level: r.rule_level, url: r.rule_url, context: context(r.match_context) })) },
            { key: 'ids', title: 'Network IDS', rules: list(attr.crowdsourced_ids_results).map(r => ({ name: r.rule_msg, shown: r.rule_msg, description: r.rule_category, set: r.rule_source, level: r.alert_severity, url: r.rule_url, id: r.rule_id, context: context(r.alert_context) })) },
        ].filter(group => group.rules.length);
    }
    const LEVELS = { critical: 'critical', high: 'high', medium: 'medium', low: 'low' };
    function rulesHtml(attr) {
        const groups = matchedRules(attr);
        if (!groups.length) return '<p class="vtr-note">VirusTotal reported no matched YARA, Sigma or IDS rules.</p>';
        const card = (key, r) => `<article class="vtr-rule">
            <div class="vtr-rule-head"><strong title="${esc(r.name || '')}">${esc(r.shown || 'Unnamed rule')}</strong>${r.level ? M.badge(LEVELS[r.level] || 'neutral', sentence(r.level)) : ''}
                ${key !== 'ids' && r.name ? `<button type="button" class="sigma-btn-secondary hd-small" data-vt-act="rule" data-kind="${key}" data-name="${esc(r.name)}" title="Look for this rule in the local ${key === 'yara' ? 'YARA' : 'SIGMA'} rules">${icon('search')} Find Local Rule</button>` : ''}</div>
            ${r.description ? `<p>${esc(r.description)}</p>` : ''}
            <small>${[r.author && `Author: ${esc(r.author)}`, r.set && `Ruleset: ${esc(r.set)}`, r.id && `Rule ID: ${esc(r.id)}`, r.date && `Matched ${esc(r.date)}`, esc(r.note || ''), external(r.url, 'Rule source')].filter(Boolean).map(x => `<span>${x}</span>`).join('')}</small>
            ${r.context?.length ? more('Match context', readable(r.context), String(r.context.length)) : ''}</article>`;
        return `<p class="vtr-note">Matches of crowdsourced rules reported by VirusTotal, not local MANTIS scans. A match is not a confirmed malicious finding.</p>
            ${groups.map(g => more(g.title, g.rules.slice(0, 10).map(r => card(g.key, r)).join('') + (g.rules.length > 10 ? more('More rules', g.rules.slice(10).map(r => card(g.key, r)).join(''), String(g.rules.length - 10)) : ''), count(g.rules.length, 'match', 'matches'), true)).join('')}`;
    }

    /** Opens the local copy of a rule, but only when exactly one local rule has this name. */
    async function findRule(kind, name) {
        const url = kind === 'yara' ? `/api/yara/rules/search?limit=100&q=${encodeURIComponent(name)}` : `/api/sigma/rules?page_size=100&q=${encodeURIComponent(name)}`;
        const response = await fetch(url);
        if (!response.ok) throw new Error('The local rules could not be searched.');
        const data = await response.json(), same = x => String(x || '').trim().toLowerCase() === name.trim().toLowerCase();
        const found = list(data.rules || data.results).filter(r => same(kind === 'yara' ? r.rule || r.name : r.title));
        if (found.length !== 1) return window.showNotification?.(found.length ? `${found.length} local rules have this name. Search for it in the ${kind === 'yara' ? 'YARA' : 'SIGMA'} page.` : 'This rule is not in the local repositories.');
        const [r] = found;
        if (kind === 'yara') window.yaraOpenRuleModal(r.repository, r.rule || r.name, r.namespace);
        else window.openSigmaRule(r.repo_id, r.filename);
    }

    // ---- Relations ----

    const RELATIONS = [
        ['contacted_domains', 'Contacted Domains', 'language', 'domain'], ['contacted_ips', 'Contacted IPs', 'lan', 'ip'], ['contacted_urls', 'Contacted URLs', 'link', 'url'],
        ['dropped_files', 'Dropped Files', 'download', 'file'], ['bundled_files', 'Bundled Files', 'archive', 'file'], ['compressed_parents', 'Compressed Parents', 'folder_zip', 'file'],
        ['execution_parents', 'Execution Parents', 'directions_run', 'file'], ['referrer_files', 'Referrer Files', 'upload_file', 'file'], ['pe_resource_parents', 'PE Resource Parents', 'inventory_2', 'file'],
        ['behaviour_summary', 'Sandbox Behaviors', 'visibility', 'behaviour'], ['itw_urls', 'In-the-Wild URLs', 'cloud_download', 'url'], ['itw_domains', 'In-the-Wild Domains', 'cloud', 'domain'],
        ['embedded_urls', 'Embedded URLs', 'code', 'url'], ['embedded_ips', 'Embedded IPs', 'code', 'ip'], ['similar_files', 'Similar Files', 'content_copy', 'file'], ['collections', 'Collections', 'layers', 'collection'],
    ];
    const relationOf = id => RELATIONS.find(r => r[0] === id);
    const STATES = { empty: ['remove_circle', 'No records'], restricted: ['lock', 'Restricted by subscription'], unsupported: ['block', 'Not available for this file'], rate: ['schedule', 'Rate limit reached'], key: ['key', 'API key required'], error: ['warning', 'Provider error'] };
    const sizeOf = data => Array.isArray(data) ? data.length : Object.keys(plain(data)).length;

    /** State of one relation. Lookups saved by earlier versions have records without a state. */
    function relationState(results, id) {
        const saved = results?.virustotal?.relations_meta?.[id], data = results?.vt_relations?.[id];
        if (saved) return { ...saved, data };
        return data === undefined ? null : { state: sizeOf(data) ? 'records' : 'empty', data };
    }
    const mark = entry => {
        if (!entry) return '';
        if (entry.state === 'records') return Array.isArray(entry.data) ? `<span class="vtr-count" title="${entry.cursor ? 'Loaded so far, more available' : 'Loaded records'}">${entry.data.length}${entry.cursor ? '+' : ''}</span>` : `<span class="vtr-count">${icon('check_circle')}</span>`;
        const [name, label] = STATES[entry.state] || STATES.error;
        return `<span class="vtr-count" role="img" aria-label="${label}" title="${label}">${icon(name)}</span>`;
    };
    const navButton = ([id, label, symbol], results, active) => `<button type="button" class="vt-rel-pill${active ? ' active' : ''}" data-vt-act="relation" data-rel="${id}" aria-pressed="${!!active}">${icon(symbol)} <span>${label}</span>${mark(relationState(results, id))}</button>`;

    const relationsHtml = results => `<p class="vtr-note">Passive records from VirusTotal. A category is requested only when you select it. A relation does not prove that this file caused the record.</p>
        <div class="vtr-relations vt-relations-layout"><div class="vt-relations-nav dark-scroll" role="group" aria-label="File relationship categories">${RELATIONS.map(r => navButton(r, results)).join('')}</div>
        <div class="vt-rel-view-pane" aria-live="polite"><div class="ioc-state-body"><div><p>Select a category to load its records.</p></div></div></div></div>`;

    /** Technical value with a copy button. A long hash is cut in tables, its full value is in the tooltip. */
    const mono = (type, value) => `<span class="tfx-value"><code${type === 'hash' ? ` class="is-hash" title="${esc(value)}"` : ''}>${esc(value)}</code>${copyBtn(value, type === 'hash' ? 'hash' : 'value')}</span>`;
    const ratio = attr => { const t = tally(attr); return t.completed ? `<span class="${t.malicious ? 'is-bad' : t.suspicious ? 'is-warn' : ''}" title="${esc(ratioTip(t))}">${t.malicious} / ${t.completed}</span>` : ''; };
    const KINDS = {
        file: [['Filename', 'Hash', 'Type', 'Size', 'Detections', 'Last analysis'], (a, item) => [esc(nameOf(a) || 'Not reported'), mono('hash', a.sha256 || item.id || a.md5), esc(a.type_description || a.type_tag || ''), has(a.size) ? M.formatBytes(a.size) : '', ratio(a), esc(when(a.last_analysis_date))]],
        domain: [['Domain', 'Detections', 'Registrar', 'Created', 'Last analysis'], (a, item) => [mono('domain', item.id), ratio(a), esc(a.registrar || ''), esc(when(a.creation_date)), esc(when(a.last_analysis_date))]],
        ip: [['IP address', 'Detections', 'Network owner', 'Country', 'Last analysis'], (a, item) => [mono('ip', item.id), ratio(a), esc([a.asn && `AS${a.asn}`, a.as_owner].filter(Boolean).join(' ')), M.country(a.country), esc(when(a.last_analysis_date))]],
        url: [['URL', 'Detections', 'Page title', 'Last analysis'], (a, item) => [a.url ? mono('url', a.url) : `<span class="vtr-mono">${esc(item.id)}</span>`, ratio(a), esc(a.title || ''), esc(when(a.last_analysis_date))]],
        collection: [['Collection', 'Description', 'Created'], (a, item) => [`<strong>${esc(a.name || item.id)}</strong> ${external(`https://www.virustotal.com/gui/collection/${encodeURIComponent(item.id)}`, 'Open')}`, esc(a.description || ''), esc(when(a.creation_date))]],
    };

    function behaviours(data) {
        const b = plain(data), used = [];
        const part = (key, title, render) => {
            used.push(key);
            const value = b[key], n = sizeOf(value);
            return n ? more(title, render(value), String(n), n <= 10) : '';
        };
        const lines = value => `<ul class="vtr-names vtr-mono">${list(value).map(x => `<li>${typeof x === 'object' ? esc(x?.path || x?.key || x?.name || Object.values(plain(x)).filter(v => typeof v !== 'object').join(' ')) : esc(x)}</li>`).join('')}</ul>`;
        const tree = nodes => `<ul class="vtr-names vtr-mono">${list(nodes).map(p => `<li>${esc(p.name || p.process_id || '')}${list(p.children).length ? tree(p.children) : ''}</li>`).join('')}</ul>`;
        return [
            part('mitre_attack_techniques', 'MITRE ATT&CK techniques', v => table(['Technique', 'Observation', 'Severity'], list(v).map(x => `<tr><td class="vtr-mono">${esc(x.id || '')}</td><td>${esc(x.signature_description || '')}</td><td>${esc(sentence(String(x.severity || '').replace('IMPACT_SEVERITY_', '').toLowerCase()))}</td></tr>`).join(''))),
            part('attack_techniques', 'ATT&CK observations', v => table(['Technique', 'Observation'], Object.entries(plain(v)).map(([id, x]) => `<tr><td class="vtr-mono">${esc(id)}</td><td>${esc(list(x).map(y => y?.description || y?.name || '').filter(Boolean).join('; '))}</td></tr>`).join(''))),
            part('processes_tree', 'Processes', tree), part('command_executions', 'Commands', lines),
            part('dns_lookups', 'DNS lookups', v => table(['Hostname', 'Resolved addresses'], list(v).map(x => `<tr><td>${x.hostname ? mono('domain', x.hostname) : ''}</td><td>${list(x.resolved_ips).map(ip => mono('ip', ip)).join(' ')}</td></tr>`).join(''))),
            part('http_conversations', 'HTTP requests', v => table(['Method', 'URL', 'Status'], list(v).map(x => `<tr><td>${esc(x.request_method || '')}</td><td>${x.url ? mono('url', x.url) : ''}</td><td>${esc(x.response_status_code ?? '')}</td></tr>`).join(''))),
            part('ip_traffic', 'IP traffic', v => table(['Destination', 'Port', 'Protocol'], list(v).map(x => `<tr><td>${x.destination_ip ? mono('ip', x.destination_ip) : ''}</td><td>${esc(x.destination_port ?? '')}</td><td>${esc(x.transport_layer_protocol || '')}</td></tr>`).join(''))),
            part('files_dropped', 'Files dropped', v => table(['Path', 'SHA-256'], list(v).map(x => `<tr><td class="vtr-mono">${esc(x.path || '')}</td><td>${x.sha256 ? mono('hash', x.sha256) : ''}</td></tr>`).join(''))),
            part('files_written', 'Files written', lines), part('files_deleted', 'Files deleted', lines), part('registry_keys_set', 'Registry keys set', lines), part('mutexes_created', 'Mutexes', lines), part('tags', 'Tags', lines),
            (rest => Object.keys(rest).length ? more('Other observations', facts(rest), String(Object.keys(rest).length)) : '')(Object.fromEntries(Object.entries(b).filter(([key, value]) => !used.includes(key) && has(value) && !(typeof value === 'object' && !sizeOf(value))))),
        ].join('');
    }

    function paneHtml(id, entry) {
        const [, label, , kind] = relationOf(id);
        const box = (title, text, action = '') => `<div class="ioc-state-body"><div><strong>${esc(title)}</strong>${text ? `<p>${esc(text)}</p>` : ''}${action}</div></div>`;
        const load = btn('load', entry ? 'Try Again' : 'Load from VirusTotal', `data-rel="${id}"`);
        if (!entry) return box('Not collected', 'These relations were not saved with this lookup.', load);
        if (entry.state === 'loading') return `<div class="ioc-state-body"><div><p>${icon('progress_activity', 'ms-spin')} Loading ${esc(label)}</p></div></div>`;
        if (entry.state === 'empty') return box('No records', `VirusTotal has no ${label.toLowerCase().replace(/\b(ips|urls|pe)\b/g, x => x === 'ips' ? 'IPs' : x === 'urls' ? 'URLs' : 'PE')} for this file.`);
        if (entry.state === 'restricted') return box('Restricted by subscription', 'Your VirusTotal API key does not include this relationship. This does not mean that there are no records.');
        if (entry.state === 'unsupported') return box('Not available for this file', 'VirusTotal does not offer this relationship for this file.');
        if (entry.state !== 'records') return box((STATES[entry.state] || STATES.error)[1], entry.message || 'VirusTotal could not be reached.', load);
        if (kind === 'behaviour') return `<div class="vtr-rel-head"><strong>${label}</strong><span>Combined from the sandbox runs in VirusTotal</span></div>${behaviours(entry.data)}`;
        const [heads, cells] = KINDS[kind], items = list(entry.data);
        const total = Number(entry.count) > items.length ? `, VirusTotal reports ${Number(entry.count).toLocaleString()}` : '';
        return `<div class="vtr-rel-head"><strong>${label}</strong><span>${esc(`${count(items.length, 'record')} loaded${total}${entry.cursor ? ', more available' : ''}`)}</span>
                <input type="search" class="vt-engine-search" data-vt-search="records" placeholder="Filter loaded records" aria-label="Filter loaded records"></div>
            ${table(heads, items.map(item => {
                const attr = plain(item?.attributes), id = item?.id || '';
                const row = item?.error ? [`<span class="vtr-mono">${esc(id)}</span> <small>Details not available in VirusTotal</small>`, ...heads.slice(1).map(() => '')] : cells(attr, { ...item, id });
                return `<tr>${row.map(cell => `<td>${cell || '<span class="vtr-na">Not reported</span>'}</td>`).join('')}</tr>`;
            }).join(''))}
            <p class="vtr-note" data-vt-none hidden>No loaded record matches this filter.</p>
            ${entry.message ? `<p class="vtr-note is-warn">${esc(entry.message)}</p>` : ''}
            ${entry.cursor ? btn('load', 'Load More', `data-rel="${id}" data-more="1"`) : ''}`;
    }

    const runOf = node => window.IocSearch.runFor(node.closest('.result-block'));
    const loading = new WeakMap(); // results -> relations that are being requested
    const ERRORS = { restricted: 'restricted', unsupported: 'unsupported', rate_limited: 'rate', key: 'key' };
    const save = run => { if (run.historyId) window.saveHistory(run.type, run.indicator, run.results).catch(e => console.error('History save error:', e)); };
    async function request(run, relation, cursor = '') {
        const key = (document.getElementById('vt-key')?.value || '').trim() || localStorage.getItem('ioc_vt_key') || '';
        const response = await fetch('/api/vt-relation', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ indicator: run.indicator, type: run.type, relation, cursor, vt_key: key }) });
        const data = await response.json().catch(() => ({}));
        if (!response.ok || data.error) throw Object.assign(new Error(typeof data.error === 'string' ? data.error : `The request failed (HTTP ${response.status}).`), { state: ERRORS[data.error_code] || 'error' });
        return data;
    }
    function draw(box, results, id) {
        box.querySelector(`[data-rel="${id}"]`).outerHTML = navButton(relationOf(id), results, box.dataset.rel === id);
        if (box.dataset.rel === id) box.querySelector('.vt-rel-view-pane').innerHTML = paneHtml(id, loading.get(results)?.has(id) ? { state: 'loading' } : relationState(results, id));
    }
    async function loadRelation(box, run, id, next = false) {
        const results = run.results, active = loading.get(results) || new Set(), known = relationState(results, id);
        if (active.has(id)) return;
        loading.set(results, active.add(id));
        if (!next) draw(box, results, id);
        let meta;
        try {
            const data = await request(run, id, next ? known.cursor : ''), records = data.data ?? [];
            const all = next ? [...list(known.data), ...list(records)] : records;
            (results.vt_relations ||= {})[id] = all;
            meta = { state: sizeOf(all) ? 'records' : 'empty', cursor: data.meta?.cursor || '', count: data.meta?.count ?? null, at: Date.now() };
        } catch (error) {
            const message = error instanceof TypeError ? 'MANTIS could not be reached.' : error.message;
            meta = next ? { state: 'records', cursor: known.cursor, count: known.count, message: `The next page could not be loaded: ${message}` } : { state: error.state || 'error', message };
        }
        active.delete(id);
        if (results.virustotal) (results.virustotal.relations_meta ||= {})[id] = meta;
        if (box.isConnected) draw(box, results, id);
        save(run);
    }

    // ---- Comments ----

    const COMMENTS = 5;
    function commentsHtml(vt, shown = COMMENTS, note = '') {
        const all = list(vt.data.comments), meta = plain(vt.data.comments_meta), hash = hashOf(vt);
        const page = { ip_address: 'ip-address', domain: 'domain', url: 'url' }[vt.data.type], link = page ? '' : external(guiUrl(hash, 'community'), 'Open in VirusTotal');
        if (!all.length) return `<p class="vtr-note">${meta.error ? `Comments could not be loaded: ${esc(meta.error)}` : 'VirusTotal returned no community comments.'} ${link}</p>`;
        return `<p class="vtr-note">Written by VirusTotal users, not verified. ${esc(`${count(all.length, 'comment')} loaded${meta.cursor ? ', more available' : ''}.`)} ${link}</p>
            ${all.slice(0, shown).map(c => {
                const a = plain(c?.attributes), votes = plain(a.votes), text = String(a.text || ''), author = c?.relationships?.author?.data?.id || a.author;
                return `<article class="vtr-comment"><div><span>${esc(author || 'Author not included')}</span><span>${esc(when(a.date) || 'Date not reported')}</span>
                    <span title="Positive and negative votes">${icon('thumb_up')} ${Number(votes.positive) || 0}, ${Number(votes.negative) || 0} negative</span></div>
                    <p${text.length > 600 ? ' class="is-cut"' : ''}>${esc(text)}</p>${text.length > 600 ? btn('comment', 'Show Full Comment') : ''}</article>`;
            }).join('')}
            ${note ? `<p class="vtr-note is-warn">${esc(note)}</p>` : ''}
            ${all.length > shown ? btn('comments', `Show ${Math.min(10, all.length - shown)} More`, `data-shown="${shown + 10}"`) : meta.cursor ? btn('comments-load', 'Load More Comments') : ''}`;
    }
    async function loadComments(button) {
        const run = runOf(button), vt = run.results.virustotal, box = button.closest('.vtr-comments');
        button.disabled = true;
        let note = '';
        const before = list(vt.data.comments).length;
        try {
            const data = await request(run, 'comments', vt.data.comments_meta.cursor);
            vt.data.comments = [...list(vt.data.comments), ...list(data.data)];
            vt.data.comments_meta = { cursor: data.meta?.cursor || '' };
            save(run);
        } catch (error) { note = `More comments could not be loaded: ${error.message}`; }
        box.innerHTML = commentsHtml(vt, Math.max(before, vt.data.comments.length), note);
    }

    // ---- IP addresses, domains and URLs ----

    const pivot = (value, type) => has(value) ? `<a href="#" class="pivot-link vtr-mono" data-indicator="${esc(value)}" data-type="${type}">${esc(value)}</a>` : '';
    const na = '<span class="vtr-na">Not reported</span>';
    const party = value => { const p = plain(value); return [p.CN, p.O !== p.CN && p.O, p.C].filter(Boolean).join(', '); };
    const chips = values => `<div class="vtr-tags">${values.map(x => `<span class="vtr-tag">${x}</span>`).join('')}</div>`;
    const first25 = (heads, items, row) => table(heads, items.slice(0, 25).map(row).join('')) + (items.length > 25 ? more(`Show the other ${items.length - 25}`, table(heads, items.slice(25).map(row).join(''))) : '');

    /** Findings that VirusTotal users and partners published about the indicator. */
    function contextHtml(attr) {
        const items = list(attr.crowdsourced_context).map(plain).filter(c => c.title || c.details);
        const card = c => `<article class="vtr-rule"><div class="vtr-rule-head"><strong>${esc(c.title || 'Reported context')}</strong>${c.severity ? M.badge(LEVELS[String(c.severity).toLowerCase()] || 'neutral', sentence(c.severity), 'Severity stated by the source') : ''}</div>
            ${c.details ? `<p>${esc(c.details)}</p>` : ''}<small>${[c.source && `Source: ${esc(c.source)}`, when(c.timestamp) && esc(when(c.timestamp)), external(c.reference || c.link || c.url, 'Report')].filter(Boolean).map(x => `<span>${x}</span>`).join('')}</small></article>`;
        return items.length ? `${items.slice(0, 5).map(card).join('')}${items.length > 5 ? more('More reported context', items.slice(5).map(card).join(''), String(items.length - 5)) : ''}
            <p class="vtr-note">Stated by the named source and repeated by VirusTotal. MANTIS did not check it.</p>` : '';
    }

    function registrationHtml(attr, type) {
        const rdap = plain(attr.rdap), event = name => list(rdap.events).map(plain).find(e => String(e.event_action).toLowerCase() === name)?.event_date || '', day = x => String(x).slice(0, 10);
        const range = [rdap.start_address, rdap.end_address].filter(Boolean).join(' to '), votes = plain(attr.total_votes), categories = Object.entries(plain(attr.categories)), ranks = Object.entries(plain(attr.popularity_ranks));
        const facts = rows([['Network', attr.asn ? { html: `${pivot(`AS${attr.asn}`, 'infra')}${attr.as_owner ? ` ${esc(attr.as_owner)}` : ''}` } : attr.as_owner], ['Address range', attr.network || range, true], ['Country', attr.country || rdap.country], ['Registry', attr.regional_internet_registry],
            ['Network name', type === 'ip' ? rdap.name || rdap.handle : ''], ['Registrar', attr.registrar], ['Registered', when(attr.creation_date) || day(event('registration'))], ['Registration changed', when(attr.last_update_date) || day(event('last changed'))], ['Registration ends', when(attr.expiration_date) || day(event('expiration'))],
            ['Page title', attr.title], ['Final address', attr.last_final_url && attr.last_final_url !== attr.url ? { html: pivot(attr.last_final_url, 'url') } : ''], ['HTTP status', attr.last_http_response_code], ['Server', plain(attr.last_http_response_headers).server || plain(attr.last_http_response_headers).Server],
            ['Content type', plain(attr.last_http_response_headers)['content-type'] || plain(attr.last_http_response_headers)['Content-Type']], ['Content SHA-256', attr.last_http_response_content_sha256 ? { html: mono('hash', attr.last_http_response_content_sha256) } : ''],
            ['First submission', when(attr.first_submission_date)], ['Last submission', when(attr.last_submission_date)], ['Submissions', has(attr.times_submitted) ? Number(attr.times_submitted).toLocaleString() : ''],
            ['Votes of users', has(votes.malicious) || has(votes.harmless) ? `${votes.malicious || 0} malicious, ${votes.harmless || 0} harmless` : ''], ['Threat names', list(attr.threat_names).join(', ')],
            ['JARM', attr.jarm ? { html: `${esc(attr.jarm)} ${copyBtn(attr.jarm, 'JARM')}` } : '', true], ['Favicon MD5', plain(attr.favicon).raw_md5 ? { html: `${esc(attr.favicon.raw_md5)} ${copyBtn(attr.favicon.raw_md5, 'favicon MD5')}` } : '', true], ['Favicon dHash', plain(attr.favicon).dhash, true]]);
        return `${facts}${categories.length ? `<h4>Categories by vendor</h4>${chips(categories.map(([vendor, c]) => `${esc(c)} <small>${esc(vendor)}</small>`))}` : ''}
            ${ranks.length ? `<h4>Popularity ranks</h4>${chips(ranks.map(([name, r]) => `${esc(name)}: ${esc(plain(r).rank ?? '')}`))}` : ''}
            ${list(attr.redirection_chain).length ? more('Redirects', `<ul class="vtr-names">${attr.redirection_chain.map(u => `<li>${pivot(u, 'url')}</li>`).join('')}</ul>`, String(attr.redirection_chain.length), true) : ''}
            ${list(attr.outgoing_links).length ? more('Links on the page', `<ul class="vtr-names">${attr.outgoing_links.map(u => `<li>${pivot(u, 'url')}</li>`).join('')}</ul>`, String(attr.outgoing_links.length)) : ''}
            ${attr.whois ? more('WHOIS record', `<pre class="vtr-pre">${esc(attr.whois)}</pre>`, when(attr.whois_date)) : ''}`;
    }

    function dnsHtml(attr) {
        const records = list(attr.last_dns_records).map(plain).filter(r => r.type && has(r.value)), kind = r => ({ A: 'ip', AAAA: 'ip', CNAME: 'domain', MX: 'domain', NS: 'domain' }[r.type]);
        return records.length ? `${first25(['Type', 'Value', 'TTL'], records, r => `<tr><td>${esc(r.type)}</td><td class="vtr-mono">${kind(r) ? pivot(r.value, kind(r)) : esc(r.value)}${has(r.priority) ? ` <small>priority ${esc(r.priority)}</small>` : ''}</td><td>${has(r.ttl) ? `${Number(r.ttl).toLocaleString()} s` : na}</td></tr>`)}
            <p class="vtr-note">Seen by VirusTotal${attr.last_dns_records_date ? ` on ${esc(when(attr.last_dns_records_date))}` : ''}. The records can have changed.</p>` : '';
    }

    function certificateHtml(vt) {
        const attr = vt.data.attributes, last = plain(attr.last_https_certificate), seen = new Set(), items = [];
        const add = (c, at, id) => { const key = c.thumbprint_sha256 || id || c.serial_number; if (key && !seen.has(key)) { seen.add(key); items.push({ ...c, at }); } };
        add(last, attr.last_https_certificate_date);
        list(vt.data.historical_ssl_certificates).map(plain).forEach(c => add(plain(c.attributes), plain(c.attributes).first_seen_date, c.id));
        return items.length ? `${first25(['Subject', 'Issuer', 'Valid from', 'Valid to', 'SHA-256'], items, (c, i) => `<tr><td>${c.subject?.CN && /\./.test(c.subject.CN) ? pivot(c.subject.CN.replace(/^\*\./, ''), 'domain') : esc(party(c.subject)) || na}${i === 0 && last.subject ? '<small class="tfx-desc">Latest certificate</small>' : ''}</td><td>${esc(party(c.issuer)) || na}</td>
            <td>${esc(String(plain(c.validity).not_before || '').slice(0, 10)) || na}</td><td>${esc(String(plain(c.validity).not_after || '').slice(0, 10)) || na}</td><td>${c.thumbprint_sha256 ? mono('hash', c.thumbprint_sha256) : na}</td></tr>`)}` : '';
    }

    function servicesHtml(vt) {
        const attr = vt.data.attributes, info = attr.port_info || attr.services, ports = Array.isArray(info) ? info.map(plain).map(p => [p.port ?? p.number, p]) : Object.entries(plain(info)).map(([n, p]) => [n, plain(p)]);
        const tech = list(vt.data.scanning_technologies || attr.scanning_technologies).map(plain).map(x => ({ id: x.id, ...plain(x.attributes || x) })).filter(x => x.product || x.vendor || x.id);
        const cve = c => { const id = String(typeof c === 'string' ? c : plain(c).id || plain(c).name || ''); return /^CVE-\d{4}-\d+$/i.test(id) ? external(`https://nvd.nist.gov/vuln/detail/${id}`, id) : esc(id); };
        return `${ports.length ? first25(['Port', 'State', 'Service', 'Response', 'Last seen'], ports, ([n, p]) => `<tr><td class="vtr-mono">${esc(n)}/${esc(p.protocol || p.transport || 'tcp')}</td><td>${esc(sentence(p.state || p.status || '')) || na}</td><td>${esc(p.service || p.name || '') || na}</td><td class="vtr-mono">${esc(p.banner || p.response || '') || na}</td><td>${esc(when(p.last_seen || p.last_seen_open)) || na}</td></tr>`) : ''}
            ${tech.length ? first25(['Technology', 'Version', 'Ports', 'Listed vulnerabilities'], tech, x => `<tr><td>${esc(x.product || x.vendor || x.id)}${x.cpe ? `<small class="tfx-desc vtr-mono">${esc(list(x.cpe).join(', ') || x.cpe)}</small>` : ''}</td><td>${esc(x.version || '') || na}</td><td class="vtr-mono">${esc(list(x.ports).join(', ')) || na}</td><td>${list(x.cves).map(cve).join(', ') || na}</td></tr>`)
                + '<p class="vtr-note">A listed vulnerability follows from the product version. It does not show that the host can be exploited.</p>' : ''}`.trim();
    }

    /** Cards of an address, domain or URL that follow the detections. The order puts findings before registration data. */
    function networkSections(vt, type) {
        const attr = plain(vt.data?.attributes), part = (title, symbol, order, html, kind = '') => html.trim() ? [{ title, icon: symbol, order, html: `<div class="vtr vt-details-grid ${kind}">${html}</div>` }] : [];
        if (!vt.data?.attributes) return [];
        return [...part('Reported Context', 'campaign', 3, contextHtml(attr)), ...part(type === 'url' ? 'Page and Submissions' : 'Registration and Network', type === 'url' ? 'language' : 'badge', 4, registrationHtml(attr, type)), ...part('Services and Technology', 'lan', 5, servicesHtml(vt)),
            ...part('DNS Records', 'dns', 6, dnsHtml(attr)), ...part('HTTPS Certificates', 'workspace_premium', 7, certificateHtml(vt)), ...part('Community Comments', 'forum', 9, list(vt.data.comments).length || plain(vt.data.comments_meta).error ? commentsHtml(vt) : '', 'vtr-comments')];
    }

    /** Cards of a file lookup in reading order. */
    function fileSections(vt, results) {
        const attr = vt.data.attributes, hash = hashOf(vt), part = (title, symbol, html, kind = '') => ({ title, icon: symbol, html: `<div class="vtr vt-details-grid ${kind}">${html}</div>` });
        return [
            part('File Overview', 'description', overview(vt)),
            part('Security Engine Detections', 'security', detections(attr)),
            part('File Details', 'fingerprint', details(attr)),
            part('Dynamic Analysis and Sandbox Verdicts', 'inventory_2', sandboxes(attr, hash)),
            part('Matched Detection Rules', 'verified_user', rulesHtml(attr)),
            part('File Relationships', 'lan', relationsHtml(results)),
            part('Community Comments', 'forum', commentsHtml(vt), 'vtr-comments'),
        ];
    }

    const ACTIONS = {
        copy: b => M.copyText(b.dataset.value).then(() => window.showNotification?.('Copied.')),
        download: b => window.downloadVtSample(b.dataset.hash),
        engines(b) {
            const box = b.closest('.vtr-engines');
            box.dataset.filter = b.dataset.filter;
            box.querySelectorAll('.vt-filter-btn').forEach(x => { x.classList.toggle('active', x === b); x.setAttribute('aria-pressed', String(x === b)); });
            filterEngines(box);
        },
        relation(b) {
            const box = b.closest('.vtr-relations'), run = runOf(b), id = b.dataset.rel, before = box.dataset.rel;
            box.dataset.rel = id;
            if (before && before !== id) draw(box, run.results, before);
            // Saved lookups contact VirusTotal only after an explicit request.
            if (!relationState(run.results, id) && !run.restoredAt) loadRelation(box, run, id); else draw(box, run.results, id);
            box.querySelector(`.vt-rel-pill[data-rel="${id}"]`).focus({ preventScroll: true });
        },
        load(b) { b.disabled = true; loadRelation(b.closest('.vtr-relations'), runOf(b), b.dataset.rel, !!b.dataset.more); },
        rule(b) { b.disabled = true; findRule(b.dataset.kind, b.dataset.name).catch(e => window.showNotification?.(e.message)).finally(() => { b.disabled = false; }); },
        comment(b) { b.previousElementSibling.classList.remove('is-cut'); b.remove(); },
        comments(b) { b.closest('.vtr-comments').innerHTML = commentsHtml(runOf(b).results.virustotal, Number(b.dataset.shown)); },
        'comments-load': loadComments,
    };
    document.addEventListener('click', event => {
        const button = event.target.closest?.('[data-vt-act]');
        if (button) ACTIONS[button.dataset.vtAct]?.(button);
    });
    document.addEventListener('input', event => {
        const kind = event.target.dataset?.vtSearch;
        if (kind === 'engines') filterEngines(event.target.closest('.vtr-engines'));
        else if (kind === 'records') {
            const pane = event.target.closest('.vt-rel-view-pane'), query = event.target.value.trim().toLowerCase();
            let shown = 0;
            pane.querySelectorAll('tbody tr').forEach(row => { row.hidden = !row.textContent.toLowerCase().includes(query); if (!row.hidden) shown += 1; });
            pane.querySelector('[data-vt-none]').hidden = shown > 0;
        }
    });
    window.IocVirusTotal = { tally, bar, engineList, ratioTip, fileSections, networkSections, relationState, matchedRules, ui: { rows, more, table, copyBtn, external, list, plain, has, count, sentence, readable } };
})();

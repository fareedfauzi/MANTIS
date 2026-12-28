/**
 * YARAify results of an IOC lookup, next to local YARA rules for the same file.
 * Rule matches come from YARAify. A local rule that names the hash is a reference by its author, never a detection.
 */
(() => {
    const M = window.MantisUtils, esc = M.escapeHtml, icon = M.icon;
    const { rows, more, table, copyBtn, external, list, plain, has, count } = window.IocVirusTotal.ui;
    const SIZE = 10, NONE = 'Not reported';

    const known = value => has(value) && !/^(n\/a|xxx)$/i.test(String(value)) ? value : '';
    const objects = value => list(value).filter(v => v && typeof v === 'object');
    const time = value => window.IocThreatFox.utc(value) || (has(value) ? String(value) : '');
    const sizeOf = f => { const n = Number(f.file_size); return has(f.file_size) && Number.isFinite(n) ? `${M.formatBytes(n)} (${n.toLocaleString()} bytes)` : ''; };
    const localOf = data => plain(data?.local_rules);
    const search = (value, type, what) => `<button type="button" class="sgm-icon-btn pivot-keyword-link" data-kw="${esc(value)}" data-kwtype="${type}" title="Search files with this ${what}" aria-label="Search files with this ${what}">${icon('search')}</button>`;
    const valueCell = (value, label, type = '') => `<span class="tfx-value"><code>${esc(value)}</code>${copyBtn(value, label)}${type ? search(value, type, label) : ''}</span>`;
    const valueTable = (heads, pairs) => { const shown = pairs.filter(([, v]) => known(v)); return shown.length ? table(heads, shown.map(([label, v, type]) => `<tr><td>${esc(label)}</td><td>${valueCell(String(v), label, type)}</td></tr>`).join('')) : ''; };

    /** One entry per rule and place, from all scans. Values of non-public rules arrive as "xxx" and are only counted. */
    function rulesOf(data) {
        const found = new Map();
        const add = (rule, where, file) => {
            const hidden = !known(rule.rule_name), name = hidden ? '' : String(rule.rule_name), uuid = known(rule.yarahub_uuid) || '';
            const key = [where, uuid || name, hidden ? rule.tlp : ''].join('|');
            const entry = found.get(key) || { name, uuid, hidden, where, tlp: rule.tlp || '', author: known(rule.author), description: known(rule.description), reference: known(rule.reference), files: new Set() };
            if (file) entry.files.add(file);
            found.set(key, entry);
        };
        for (const task of objects(plain(data.data).tasks)) {
            objects(task.static_results).forEach(r => add(r, 'file', ''));
            objects(task.unpack_results).forEach(u => objects(u.unpacked_yara_matches).forEach(r => add(r, 'unpacked', u.unpacked_file_name || u.unpacked_sha256)));
        }
        return [...found.values()].sort((a, b) => a.hidden - b.hidden || (a.where === 'unpacked') - (b.where === 'unpacked'));
    }

    const views = new WeakMap();
    const viewOf = data => { if (!views.has(data)) views.set(data, {}); return views.get(data); };
    function paged(data, part, items, heads, row, noun) {
        const pages = Math.max(1, Math.ceil(items.length / SIZE)), page = Math.min(viewOf(data)[part] || 1, pages), from = (page - 1) * SIZE;
        return `${table(heads, items.slice(from, from + SIZE).map(row).join(''))}${pages > 1 ? `<div class="sigma-pagination-bar otr-pager" style="display:flex"><span class="sigma-pagination-info">Showing ${from + 1}-${Math.min(from + SIZE, items.length)} of ${count(items.length, ...noun)}</span><div class="sigma-pagination-controls">
            <button type="button" class="sigma-page-btn" data-yfy="page" data-page="${page - 1}"${page <= 1 ? ' disabled' : ''}>${icon('chevron_left')} Prev</button><span class="vtr-note">Page ${page} of ${pages}</span><button type="button" class="sigma-page-btn" data-yfy="page" data-page="${page + 1}"${page >= pages ? ' disabled' : ''}>Next ${icon('chevron_right')}</button></div></div>` : ''}`;
    }

    // ---- Local rules ----
    const ruleButtons = r => ['view', 'workbench'].map(act => `<button type="button" class="sigma-btn-secondary hd-small" data-yfy="${act}" data-repo="${esc(r.repository)}" data-rule="${esc(r.rule)}" data-namespace="${esc(r.namespace)}">${act === 'view' ? `${icon('code')} View YARA Rule` : `${icon('open_in_new')} Open in YARA Workbench`}</button>`).join('');
    function referencesHtml(data) {
        const local = localOf(data), found = objects(local.references), card = r => `<div class="vtr-rule"><div class="vtr-rule-head"><strong>${esc(M.yaraDisplayName(r.rule))}</strong>${M.badge('neutral', 'Metadata reference')}${r.valid === false ? M.badge('high', 'Does not compile') : ''}</div>
            ${r.description ? `<p>${esc(r.description)}</p>` : ''}
            ${rows([['Rule identifier', r.rule, true], ['Repository', r.repository_label], ['Author', r.author], ['Malware family stated by the rule', r.family], ['Rule date', r.date], ['Named in field', r.field, true], ['Hash in the rule', r.hash, true], ['License and sharing', { html: M.yaraRightsHtml(r.rights) }], ['Reference', M.safeUrl(r.reference) ? { html: external(r.reference, 'Open reference') } : r.reference]])}
            <div class="vtr-rel-head">${ruleButtons(r)}</div></div>`;
        const missing = list(local.not_indexed);
        return `${found.length ? `<p class="vtr-note">${found.length === 1 ? 'The author of this local rule names' : 'The authors of these local rules name'} this file in the rule metadata. This is a reference, not a detection: MANTIS has not run ${found.length === 1 ? 'the rule' : 'the rules'} against the file, and YARAify may not have the file. To check a match, scan the file in the YARA Sample Scanner.</p>${found.slice(0, 3).map(card).join('')}${found.length > 3 ? more('More rules', found.slice(3).map(card).join(''), String(found.length - 3)) : ''}${local.reference_total > found.length ? `<p class="vtr-note">${count(local.reference_total, 'rule')} in total, the first ${found.length} are shown.</p>` : ''}` : ''}
            ${missing.length ? `<p class="vtr-note" role="status">Not searched yet, because the rule index is being built: ${esc(missing.join(', '))}. Repeat the lookup later.</p>` : ''}${local.error ? `<p class="vtr-note" role="status">${esc(local.error)}</p>` : ''}`.trim();
    }

    // ---- One file ----
    function overview(data, at) {
        const d = plain(data.data), f = plain(d.metadata), tasks = objects(d.tasks), rules = rulesOf(data), shown = rules.filter(r => !r.hidden), clam = clamOf(data), refs = objects(localOf(data).references).length;
        const matched = new Set(shown.map(r => r.uuid || r.name)).size;
        return `<h4 class="mbz-name">${esc(tasks.map(t => t.file_name).find(known) || f.sha256_hash || 'Unnamed file')}</h4>
            ${rows([['YARA rules matched, reported by YARAify', String(matched)], ['ClamAV signatures reported', String(clam.length)], ['Local rules that name this file', localOf(data).references ? String(refs) : ''], ['File type', known(f.file_type_mime) || NONE], ['File size', sizeOf(f) || NONE],
                ['Sightings', has(f.sightings) ? String(f.sightings) : NONE], ['First seen', time(f.first_seen) || NONE], ['Last seen', time(f.last_seen) || NONE], ['Scans in this answer', String(tasks.length)], ['Collected by MANTIS', data.collected_at || at ? time(new Date(data.collected_at || at).toISOString()) : '']])}
            <p class="vtr-note">YARAify scans files that users submit. It gives no verdict, and rules can also match harmless files or only describe the file format.</p>
            <div class="vtr-rel-head aip-period"><button type="button" class="sigma-btn-secondary hd-small" data-yfy="case">${icon('add')} Add to Case</button></div>`;
    }
    const clamOf = data => [...new Set(objects(plain(data.data).tasks).flatMap(t => list(t.clamav_results)).map(String))];
    function ruleRow(data, r) {
        const where = `${r.where === 'file' ? 'Submitted file' : 'Unpacked file'}${r.files.size ? `<small class="tfx-desc">${esc([...r.files].slice(0, 3).join(', '))}${r.files.size > 3 ? ` and ${r.files.size - 3} more` : ''}</small>` : ''}`;
        if (r.hidden) return `<tr><td><strong>Non-public rule</strong><small class="tfx-desc">YARAify hides the name and the author.</small></td><td>${esc(NONE)}</td><td>${where}</td><td>${esc(r.tlp || NONE)}</td><td>Not available</td></tr>`;
        const copies = plain(localOf(data).copies), local = objects(copies[String(r.uuid).toLowerCase()] || copies[r.name]), c = local[0];
        // For unpacked files YARAify can send these three fields in another order, so they are not labelled there.
        const about = r.where === 'file' ? r.description : [r.author, r.description, r.reference].filter(Boolean).join(', ');
        return `<tr><td><strong>${esc(M.yaraDisplayName(r.name))}</strong><small class="tfx-desc vtr-mono">${esc(r.name)}</small>${about ? `<small class="tfx-desc">${esc(about)}</small>` : ''}</td>
            <td>${r.where === 'file' ? esc(r.author || NONE) : 'See the rule text'}${r.where === 'file' && r.reference ? `<small class="tfx-desc">${M.safeUrl(r.reference) ? external(r.reference, 'Open reference') : esc(r.reference)}</small>` : ''}</td><td>${where}</td><td>${esc(r.tlp || NONE)}</td>
            <td>${c ? `${esc(c.repository_label)}${c.matched_by === 'name' ? `<small class="tfx-desc">Same name only${local.length > 1 ? `, ${local.length} rules` : ''}. It can be another version.</small>` : ''}${c.family ? `<small class="tfx-desc">Family stated by the rule: ${esc(c.family)}</small>` : ''}<small class="tfx-desc">License: ${esc(c.rights?.license || 'Not stated')}${c.rights?.restricted ? '. Limited sharing.' : ''}</small>${c.date ? `<small class="tfx-desc">Rule date: ${esc(c.date)}</small>` : ''}<div class="yfy-actions">${ruleButtons(c)}</div>` : localOf(data).copies ? 'Not in the local repositories' : `<button type="button" class="sigma-btn-secondary hd-small" data-vt-act="rule" data-kind="yara" data-name="${esc(r.name)}">Find local rule</button>`}
                <div class="yfy-actions">${search(r.name, 'yara', 'YARA rule')}</div></td></tr>`;
    }
    const rulesHtml = data => {
        const all = rulesOf(data);
        return all.length ? `<p class="vtr-note">YARAify reported these matches. MANTIS did not run the rules. YARAify does not send the license of a rule, so it comes from the local copy.</p>${paged(data, 'rules', all, ['YARA rule', 'Author', 'Matched', 'Sharing', 'Local copy'], r => ruleRow(data, r), ['match', 'matches'])}` : '<p class="vtr-note">YARAify has this file but reported no YARA rule match in the scans it returned.</p>';
    };
    function detailsHtml(data) {
        const d = plain(data.data), f = plain(d.metadata), clam = clamOf(data), tasks = objects(d.tasks);
        const parts = new Map(tasks.flatMap(t => objects(t.unpack_results)).map(u => [u.unpacked_sha256 || u.unpacked_md5 || u.unpacked_file_name, u]));
        const yes = v => has(v) ? Number(v) ? 'Yes' : 'No' : NONE;
        return `${more('File hashes', valueTable(['Hash', 'Value'], [['SHA-256', f.sha256_hash], ['SHA-1', f.sha1_hash], ['MD5', f.md5_hash], ['SHA3-384', f.sha3_384]]) || '<p class="vtr-note">No hashes were reported.</p>', '', true)}
            ${clam.length ? more('ClamAV signatures', `<ul class="vtr-names">${clam.slice(0, 100).map(c => `<li class="vtr-mono">${esc(c)} ${search(c, 'clamav', 'ClamAV signature')}</li>`).join('')}</ul>`, String(clam.length), true) : ''}
            ${more('Structural fingerprints', valueTable(['Fingerprint', 'Value'], [['ImpHash', f.imphash, 'imphash'], ['TLSH', f.tlsh, 'tlsh'], ['ssdeep', f.ssdeep], ['telfhash', f.telfhash, 'telfhash'], ['gimphash', f.gimphash, 'gimphash'], ['Icon dHash', f.dhash_icon, 'icon_dhash']]) || '<p class="vtr-note">No fingerprints were reported.</p>', '', true)}
            ${parts.size ? more('Unpacked files', table(['File', 'SHA-256', 'YARA matches'], [...parts.values()].slice(0, 50).map(u => `<tr><td>${esc(u.unpacked_file_name || 'Unnamed file')}</td><td>${known(u.unpacked_sha256) ? valueCell(u.unpacked_sha256, 'SHA-256') : NONE}</td><td>${objects(u.unpacked_yara_matches).length}</td></tr>`).join('')), String(parts.size), parts.size <= 10) : ''}
            ${tasks.length ? more('Scans', table(['Time', 'File name', 'ClamAV', 'Unpacking', 'Unpacked files'], tasks.slice(0, 50).map(t => `<tr><td>${esc(time(t.time_stamp) || NONE)}</td><td>${esc(t.file_name || NONE)}</td><td>${yes(plain(t.task_parameters).clamav_scan)}</td><td>${yes(plain(t.task_parameters).unpack)}</td><td>${esc(t.unpacked_files_cnt ?? NONE)}</td></tr>`).join('')) + (tasks.length > 50 ? '<p class="vtr-note">The first 50 scans are shown.</p>' : ''), String(tasks.length), tasks.length <= 10) : ''}`;
    }

    // ---- Files of a keyword search ----
    const filesHtml = data => {
        const files = objects(data.data), info = plain(data.query_info);
        return `<p class="vtr-note">${has(info.result_count) ? `${count(Number(info.result_count), 'file')} reported by YARAify` : count(files.length, 'file')}${files.length < Number(info.result_count) ? `, ${files.length} returned` : ''}${info.search_scope ? `, search period: ${esc(info.search_scope)}` : ''}. A shared rule or fingerprint alone does not show that files are related.</p>
            ${paged(data, 'files', files, ['File', 'Type and size', 'Sightings', 'First seen', 'Last seen'], f => `<tr><td>${known(f.sha256_hash) ? valueCell(f.sha256_hash, 'SHA-256') : NONE}${known(f.md5_hash) ? `<small class="tfx-desc vtr-mono">MD5 ${esc(f.md5_hash)}</small>` : ''}</td><td>${esc(known(f.mime_type || f.file_type_mime) || NONE)}<small class="tfx-desc">${esc(sizeOf(f))}</small></td><td>${esc(f.sightings ?? NONE)}</td><td>${esc(time(f.first_seen) || NONE)}</td><td>${esc(time(f.last_seen) || NONE)}</td></tr>`, ['file'])}${rawHtml}`;
    };

    const box = (part, html) => `<div class="vtr vt-details-grid" data-yfy-part="${part}">${html}</div>`;
    const referenceTitle = 'Local Rules That Name This File';
    function sections(data, { at } = {}) {
        const refs = referencesHtml(data);
        if (Array.isArray(data.data)) return objects(data.data).length ? [{ title: 'Matching Files', icon: 'list_alt', html: box('files', filesHtml(data)) }] : [];
        if (!Object.keys(plain(data.data)).length) return [];
        return [{ title: 'YARAify Overview', icon: 'description', html: box('overview', overview(data, at)) }, { title: 'YARA Rule Matches', icon: 'verified_user', html: box('rules', rulesHtml(data)) },
            ...(refs ? [{ title: referenceTitle, icon: 'code', html: box('references', refs) }] : []), { title: 'File Details', icon: 'fingerprint', html: box('details', detailsHtml(data)) }];
    }
    /** Local references below a state without YARAify results. They do not change that state. */
    const stateExtra = data => { const refs = referencesHtml(data); return refs ? `<div class="vtr yfy-local"><h4>${referenceTitle}</h4>${refs}</div>` : ''; };

    function addToCase(run, data) {
        const T = window.CaseTools, f = plain(plain(data.data).metadata), hash = f.sha256_hash || run.indicator, at = data.collected_at || run.sources.get('yaraify')?.at;
        const names = where => [...new Set(rulesOf(data).filter(r => !r.hidden && r.where === where).map(r => r.name))].join(', ');
        const snapshot = Object.fromEntries([['YARA rules matched on the file, reported by YARAify', names('file')], ['YARA rules matched on unpacked files, reported by YARAify', names('unpacked')], ['ClamAV signatures', clamOf(data).join(', ')],
            ['Local rules that name the hash in their metadata (not a detection)', objects(localOf(data).references).map(r => `${r.rule} (${r.repository_label})`).join(', ')], ['File type', known(f.file_type_mime)], ['File size', sizeOf(f)], ['SHA-256', f.sha256_hash], ['SHA-1', f.sha1_hash], ['MD5', f.md5_hash], ['First seen', f.first_seen], ['Last seen', f.last_seen], ['Sightings', f.sightings]].filter(([, v]) => has(v)).map(([k, v]) => [k, String(v).slice(0, 1000)]));
        T.addToCase({ open: 'indicators', items: [T.iocItem(hash, 'A new indicator starts with the assessment Unknown. An existing one is linked and keeps its assessment.'),
            T.evidenceItem({ kind: 'intelligence', title: `YARAify scan of ${hash}`, source: 'YARAify', record_id: `yaraify:${hash}`, published_at: String(f.last_seen || f.first_seen || '').slice(0, 10), collected_at: at ? new Date(at).toISOString() : undefined, snapshot })] });
    }
    document.addEventListener('click', event => {
        const button = event.target.closest?.('[data-yfy]');
        if (!button) return;
        const act = button.dataset.yfy, { repo, rule, namespace } = button.dataset;
        if (act === 'view') return window.yaraOpenRuleModal(repo, rule, namespace);
        if (act === 'workbench') return window.yaraOpenRuleInWorkbench(repo, rule, namespace);
        const run = window.IocSearch.runFor(button.closest('.result-block')), data = run.results.yaraify;
        if (act === 'case') return addToCase(run, data);
        const part = button.closest('[data-yfy-part]'), name = part.dataset.yfyPart;
        viewOf(data)[name] = Number(button.dataset.page);
        part.innerHTML = name === 'files' ? filesHtml(data) : rulesHtml(data);
    });

    window.IocYaraify = { sections, stateExtra, rulesOf };
})();

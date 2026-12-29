/**
 * Existing sandbox analyses of an IOC lookup: Triage and Hybrid Analysis share one explorer and one details window.
 * Scores and verdicts are those of the provider. A low score or a missing report does not show that a file is benign.
 */
(() => {
    const M = window.MantisUtils, esc = M.escapeHtml, icon = M.icon;
    const { rows, more, table, copyBtn, external, list, plain, has, count, sentence } = window.IocVirusTotal.ui;
    const SIZE = 10, NONE = 'Not reported';

    const stamp = value => { const t = typeof value === 'number' ? value : Date.parse(value || ''); return Number.isFinite(t) ? window.IocThreatFox.utc(new Date(t).toISOString()) : has(value) ? String(value) : ''; };
    const num = value => typeof value === 'number' && Number.isFinite(value) ? value : null;
    const uniq = values => [...new Set(values.filter(has))];
    const code = (value, label) => ({ html: `<code>${esc(value)}</code>${copyBtn(value, label)}` });
    const size = value => num(value) === null ? '' : `${M.formatBytes(value)} (${value.toLocaleString()} bytes)`;
    const tags = values => list(values).length ? { html: `<div class="vtr-tags">${values.slice(0, 40).map(t => `<span class="vtr-tag">${esc(t)}</span>`).join('')}</div>` } : '';
    const names = (values, limit = 15) => { const li = values.map(v => `<li><code>${esc(v)}</code></li>`); return li.length ? { html: `<ul class="vtr-names">${li.slice(0, limit).join('')}</ul>${li.length > limit ? more('More entries', `<ul class="vtr-names">${li.slice(limit, 300).join('')}</ul>`, String(li.length - limit)) : ''}` } : ''; };
    const hashRows = h => [['MD5', h.md5], ['SHA-1', h.sha1], ['SHA-256', h.sha256], ['SHA-512', h.sha512], ['SSDEEP', h.ssdeep], ['Imphash', h.imphash]].filter(([, v]) => has(v)).map(([k, v]) => [k, code(v, k), true]);
    const note = text => `<p class="vtr-note">${esc(text)}</p>`;
    const problem = text => `<p class="vtr-note is-warn" role="status">${esc(text)}</p>`;
    const technique = t => { const id = /^T\d{4}(\.\d{3})?$/.exec(t || '')?.[0]; return id ? external(`https://attack.mitre.org/techniques/${id.replace('.', '/')}/`, id) : esc(t); };
    const heading = (text, n) => `<h5 class="sbx-heading">${esc(text)}${n ? ` <small>${esc(n)}</small>` : ''}</h5>`;
    const long = (heads, items, row, noun = 'entry', many = 'entries') => items.length ? `${table(heads, items.slice(0, 25).map(row).join(''))}${items.length > 25 ? more('Show more', table(heads, items.slice(25).map(row).join('')), count(items.length - 25, noun, many)) : ''}` : '';
    const post = async (path, body) => {
        let response;
        try { response = await fetch(`${API_BASE}/api/${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); } catch { throw new Error('MANTIS could not be reached.'); }
        const data = await response.json().catch(() => null);
        if (!response.ok || !data || data.error) throw new Error(typeof data?.error === 'string' ? data.error : typeof data?.detail === 'string' ? data.detail : `The request failed (HTTP ${response.status}).`);
        return data;
    };

    // ---- Triage ----
    const MEANING = score => score === 10 ? 'Known bad' : score >= 8 ? 'Likely malicious' : score >= 5 ? 'Suspicious' : score >= 2 ? 'Likely benign' : score === 1 ? 'No malicious behavior detected' : 'Not defined by Triage';
    const tone = score => score >= 8 ? 'high' : score >= 5 ? 'medium' : 'neutral';
    const triageScore = score => num(score) === null ? `<span class="vtr-muted">Not loaded</span>` : M.badge(tone(score), `${score}/10`, `Triage: ${MEANING(score)}`);
    /** Earlier versions saved whole reports in the list and left out the task IDs. */
    function triageTasks(report, item) {
        if (list(report.tasks).length && report.tasks[0].id !== undefined) return report.tasks;
        const raw = item?.tasks, id = plain(item?.sample).id || item?._sample_id || '';
        return (Array.isArray(raw) ? raw.map(t => ['', t]) : Object.entries(plain(raw))).filter(([, t]) => t && typeof t === 'object').map(([key, t]) => { const name = String(t.name || key || ''); return { ...t, id: id && name.startsWith(`${id}-`) ? name.slice(id.length + 1) : name, ttp: list(t.ttp), tags: list(t.tags) }; });
    }
    function triageRows(data) {
        const view = viewOf(data), saved = list(data.normalized);
        return [...list(data.data), ...view.extra].filter(x => x && typeof x === 'object').map((item, i) => {
            const found = plain(item._search), id = String(item._sample_id || found.id || (typeof item.id === 'string' ? item.id : '') || plain(item.sample).id || plain(plain(saved[i]).sample).id || '');
            const loaded = view.reports.get(id) || saved.find(n => plain(plain(n).sample).id === id && id) || (item._search ? saved[i] : null), report = plain(loaded), s = plain(report.sample);
            return { id, item, report: loaded ? { ...report, tasks: triageTasks(report, item) } : null, name: item.filename || item.url || found.filename || s.filename || 'Unnamed submission', date: item.submitted || found.submitted || s.created || '',
                score: num(s.score) ?? num(item.score), families: list(plain(report.malware).families), status: item.status || found.status || s.status || '', private: (item.private ?? found.private) === true, url: /^[\w-]+$/.test(id) ? `https://tria.ge/${id}` : '' };
        }).filter((r, i, all) => r.id && all.findIndex(x => x.id === r.id) === i);
    }
    const signatures = (sigs, total) => sigs.length ? `${sigs.map(s => { const evidence = list(s.indicators).map(i => [i.description, i.ioc, i.yara_rule].filter(has).join(': ')).filter(Boolean), text = [s.desc, s.description].find(has), body = `${text ? `<p>${esc(text)}</p>` : ''}${rows([['Label', s.label && s.label !== s.name ? s.label : ''], ['Category', s.category], ['YARA rule', s.yara_rule], ['Reference', M.safeUrl(s.url) ? { html: external(s.url, 'Open reference') } : ''], ['Evidence', names(evidence)]])}`;
            const techniques = list(s.ttp).map(technique).join(', '), head = `<span class="sbx-sig">${s.badge || (num(s.score) === null ? '' : M.badge(tone(s.score), `${s.score}/10`, 'Signature score by Triage'))}<strong>${esc(s.name || s.label || 'Unnamed signature')}</strong>${techniques ? `<small>${techniques}</small>` : ''}</span>`;
            return `<li>${body.replace(/<[^>]*>/g, '').trim() ? `<details class="vtr-more"><summary>${head}</summary><div>${body}</div></details>` : head}</li>`; }).join('').replace(/^/, '<ul class="sbx-sigs">')}</ul>${total > sigs.length ? note(`${sigs.length} of ${total} signatures are shown. The original report has all of them.`) : ''}` : '';
    const errorList = errors => list(errors).length ? `${heading('Warnings and errors')}${names(errors.map(e => typeof e === 'string' ? e : [e.task, e.reason].filter(has).join(': '))).html}` : '';

    const triage = {
        label: 'Triage', key: 'ioc_triage_key', title: 'Sandbox Analyses', noun: ['analysis', 'analyses'], rows: triageRows, id: 'Analysis ID',
        sorts: { name: 'File or address', date: 'Submitted', score: 'Score', family: 'Malware family', status: 'Status' },
        cells: r => `<td class="sbx-name"><strong title="${esc(r.name)}">${esc(r.name)}</strong><small class="tfx-desc"><code>${esc(r.id)}</code>${r.private ? ' Private to this account' : ''}</small></td><td>${esc(stamp(r.date) || NONE)}</td><td>${r.report && r.score === null ? 'No score' : triageScore(r.score)}</td><td>${r.report ? esc(r.families.join(', ') || 'None named') : '<span class="sr-only">Not loaded</span>'}</td><td>${esc(sentence(r.status || NONE))}</td>`,
        summary(data, all) {
            const loaded = all.filter(r => r.report), scores = loaded.map(r => r.score).filter(s => s !== null), top = scores.length ? Math.max(...scores) : null, signed = loaded.filter(r => list(r.report.signatures).length).length, done = all.filter(r => r.status === 'reported').length, old = !data.collected_at;
            return `${rows([['Matching analyses', data.next || viewOf(data).next ? `${all.length} listed, more available` : old ? `${all.length} saved with this lookup` : String(all.length)], ['Reports loaded', `${loaded.length} of ${all.length}`], ['Highest score', top === null ? 'Not available' : { html: `${M.badge(tone(top), `${top}/10`, `Triage: ${MEANING(top)}`)} <small>${esc(MEANING(top))}, among loaded reports</small>` }],
                    ['Malware families', loaded.length ? uniq(loaded.flatMap(r => r.families)).join(', ') || 'None named in the loaded reports' : 'No report loaded'], ['Signatures', loaded.length ? `${signed} of ${count(loaded.length, 'loaded report')} with signatures` : 'No report loaded'], ['Completed', all.some(r => r.status) ? `${done} of ${all.length}` : '']])}
                ${note('Triage rates its own analysis from 1 to 10. A low score does not show that a file is benign, and several analyses of one file are not independent confirmation.')}${data.partial ? problem(`A report could not be loaded: ${data.partial}`) : ''}`;
        },
        info: () => '',
        async load(r, data, run) { const report = await post('triage-report', { sample_id: r.id, report: 'overview', compact: true, query: data.query || '', triage_key: localStorage.getItem(this.key) || '' }); viewOf(data).reports.set(r.id, report); return report; },
        need: r => !r.report,
        tabs: r => { const n = r.report, tasks = n.tasks, behavioral = tasks.filter(t => t.kind !== 'static' && t.id); return { overview: 'Overview', static: tasks.length && !tasks.some(t => t.kind === 'static') ? '' : 'Static Analysis', behavior: behavioral.length ? 'Behavioral Findings' : '', signatures: list(n.signatures).length ? `Signatures (${n.signature_count || n.signatures.length})` : '', attack: list(n.ttps).length ? `MITRE ATT&CK (${n.ttps.length})` : '', notes: list(n.ransom_notes).length ? `Ransom Notes (${n.ransom_notes.length})` : '', tasks: tasks.length ? `Analysis Tasks (${tasks.length})` : '' }; },
        panel(tab, r, run, modal) {
            const n = r.report, s = plain(n.sample), m = plain(n.malware), c2 = plain(n.c2), config = plain(n.configuration);
            if (tab === 'overview') {
                const others = Object.entries(config).filter(([k, v]) => !['c2', 'family', 'botnet', 'campaign', 'version', 'rule'].includes(k) && !/credential|passw/i.test(k) && (typeof v !== 'object' || list(v).every(x => typeof x !== 'object') && list(v).length));
                const targets = list(n.targets), first = behavioralOf(n)[0]?.id || '';
                return `${rows([['File or address', s.filename || r.name], ['Analysis ID', code(r.id, 'analysis ID'), true], ['Triage score', { html: `${r.score === null ? 'No score' : `${triageScore(r.score)} <small>${esc(MEANING(r.score))}</small>`}` }], ['Status', sentence(r.status || NONE)], ['Malware families', r.families.length ? { html: r.families.map(f => `${esc(f)}<button type="button" class="sgm-icon-btn pivot-keyword-link" data-kw="${esc(f)}" data-kwtype="triage_family" title="Search Triage for this family" aria-label="Search Triage for ${esc(f)}">${icon('search')}</button>`).join(' ') } : 'None named'], ['Botnet', m.botnet], ['Campaign', m.campaign], ['Version', m.version],
                        ['File type', s.filetype || s.kind], ['File size', size(s.size)], ['Submitted', stamp(r.date)], ['Completed', stamp(s.completed)], ['Matched indicator', n.match ? `Found: ${n.match}` : 'Not confirmed in the loaded report'], ['Tags', tags(m.tags)]])}
                    ${rows(hashRows(plain(n.hashes)))}
                    ${targets.length > 1 ? `${heading('Files and addresses in this submission', String(targets.length))}${long(['Target', 'Score', 'Malware family', 'Tasks'], targets, t => `<tr><td class="sbx-name"><strong>${esc(t.target || NONE)}</strong>${t.sha256 ? `<small class="tfx-desc"><code>${esc(t.sha256)}</code></small>` : ''}</td><td>${num(t.score) === null ? NONE : triageScore(t.score)}</td><td>${esc(list(t.families).join(', ') || 'None named')}</td><td>${esc(list(t.tasks).join(', ') || NONE)}</td></tr>`, 'target', 'targets')}` : ''}
                    ${rows([['Command and control addresses and domains', names(uniq([...list(c2.domains), ...list(c2.ips)]))], ['URLs', names(list(c2.urls))]])}
                    ${others.length ? more('Extracted configuration', rows(others.map(([k, v]) => [sentence(k), Array.isArray(v) ? names(v.map(String)) : String(v).slice(0, 2000)])), count(others.length, 'field')) : ''}
                    ${list(n.withheld).length ? note('Triage also extracted credentials. MANTIS leaves them out because they can belong to victims.') : ''}${errorList(n.errors)}
                    ${more('Files of this analysis', `<div class="vtr-rel-head aip-period triage-run"><button type="button" class="sigma-btn-secondary hd-small triage-download" data-sample-id="${esc(r.id)}" data-kind="sample">${icon('download')} Download Sample</button>${first ? `<button type="button" class="sigma-btn-secondary hd-small triage-download" data-sample-id="${esc(r.id)}" data-task="${esc(first)}" data-kind="pcap">${icon('download')} Download Network Capture</button>` : ''}</div>${note('The sample is live malware and not protected. MANTIS asks before it downloads.')}`)}`;
            }
            if (tab === 'signatures') return signatures(n.signatures, n.signature_count);
            if (tab === 'notes') return `${note('Extracted by Triage. A note can contain data about a victim. MANTIS shows it as text and opens none of its addresses.')}${n.ransom_notes.map((x, i) => `${heading(x.family ? `Ransom note: ${x.family}` : `Ransom note ${i + 1}`)}
                ${rows([['Found in', x.path, true], ['Tasks', list(x.tasks).join(', ')], ['Email addresses', names(list(x.emails))], ['Wallet addresses', names(list(x.wallets))], ['Addresses', names(list(x.urls))], ['Other contacts', names(list(x.contact))]])}
                ${x.text ? more('Note text', `<div class="vtr-rel-head">${copyBtn(x.text, 'note text')}<span>${x.shortened ? 'Shortened. The original report has the whole text.' : ''}</span></div><pre class="vtr-pre">${esc(x.text)}</pre>`) : note('Triage gives no text for this note.')}`).join('')}`;
            if (tab === 'attack') return `${long(['Technique', 'Reported by'], n.ttps, t => `<tr><td>${technique(t)}</td><td>${esc(uniq([...list(n.signatures).filter(x => list(x.ttp).includes(t)).map(x => x.name || x.label), ...n.tasks.filter(x => list(x.ttp).includes(t)).map(x => x.id)]).slice(0, 6).join(', ') || NONE)}</td></tr>`, 'technique', 'techniques')}`;
            if (tab === 'tasks') return `${table(['Task', 'Status', 'Score', 'Environment', 'Target'], n.tasks.map(t => `<tr><td><code>${esc(t.id || NONE)}</code><small class="tfx-desc">${esc(sentence(t.kind || ''))}</small></td><td>${esc(sentence(t.status || NONE))}${t.failure ? `<small class="tfx-desc">${esc(t.failure)}</small>` : ''}</td><td>${num(t.score) === null ? 'No score' : triageScore(t.score)}</td><td>${esc([t.platform, t.resource].filter(has).join(', ') || NONE)}</td><td class="sbx-name">${esc(t.target || NONE)}</td></tr>`).join(''))}`;
            if (tab === 'static') return lazy(modal, `static:${r.id}`, () => post('triage-report', { sample_id: r.id, report: 'static', compact: true, triage_key: localStorage.getItem(this.key) || '' }), d => `${rows([['Score', num(d.score) === null ? 'No score' : { html: triageScore(d.score) }], ['Files', String(d.file_count)], ['Tags', tags(d.tags)]])}
                ${long(['File', 'Type', 'Size', 'SHA-256'], d.files, f => `<tr><td class="sbx-name"><strong>${esc(f.relpath || f.filename || NONE)}</strong>${f.error ? `<small class="tfx-desc">${esc(f.error)}</small>` : ''}</td><td>${esc(f.filetype || f.mime || NONE)}</td><td>${num(f.size) === null ? NONE : esc(M.formatBytes(f.size))}</td><td>${f.sha256 ? `<code>${esc(f.sha256)}</code>${copyBtn(f.sha256, 'SHA-256')}` : NONE}</td></tr>`, 'file', 'files')}${d.signatures.length ? heading('Static signatures') + signatures(d.signatures, 0) : ''}${errorList(d.errors)}`);
            const tasks = behavioralOf(n), task = tasks.find(t => t.id === modal.task) || tasks[0];
            return `${tasks.length > 1 ? `<label class="sbx-task">Analysis task <select class="hd-input" data-sbx-task>${tasks.map(t => `<option value="${esc(t.id)}"${t === task ? ' selected' : ''}>${esc([t.id, t.platform, num(t.score) === null ? '' : `${t.score}/10`].filter(has).join(', '))}</option>`).join('')}</select></label>` : ''}
                ${lazy(modal, `behavior:${r.id}:${task.id}`, () => post('triage-report', { sample_id: r.id, task_id: task.id, report: 'behavioral', compact: true, triage_key: localStorage.getItem(this.key) || '' }), d => `${rows([['Task', task.id, true], ['Environment', [d.platform, d.resource].filter(has).join(', ')], ['Score', num(d.score) === null ? 'No score' : { html: triageScore(d.score) }], ['Completed', stamp(d.reported)], ['Processes', String(d.process_count)], ['Network flows', String(d.flow_count)], ['Dropped or dumped files', String(d.dumped_count)], ['Tags', tags(d.tags)]])}
                    ${d.processes.length ? more('Processes', long(['Process', 'PID', 'Parent'], d.processes, p => `<tr><td class="sbx-name"><strong>${esc(p.image || NONE)}</strong>${p.cmd ? `<small class="tfx-desc"><code>${esc(p.cmd)}</code></small>` : ''}</td><td>${esc(p.pid ?? NONE)}</td><td>${esc(p.ppid ?? NONE)}</td></tr>`, 'process', 'processes'), String(d.process_count), true) : ''}
                    ${d.requests.length ? more('DNS and HTTP requests', long(['Kind', 'Request'], d.requests, q => `<tr><td>${esc([q.kind, q.method].filter(has).join(' '))}</td><td class="vtr-mono">${esc(q.value)}</td></tr>`, 'request', 'requests'), String(d.request_count)) : ''}
                    ${d.flows.length ? more('Network flows', long(['Destination', 'Protocol', 'Network'], d.flows, f => `<tr><td class="vtr-mono">${esc(f.dst || NONE)}${f.domain || f.tls_sni ? `<small class="tfx-desc">${esc(f.domain || f.tls_sni)}</small>` : ''}</td><td>${esc(f.proto || NONE)}</td><td>${[esc(f.as_org || ''), M.country(f.country)].filter(Boolean).join(', ') || NONE}</td></tr>`, 'flow', 'flows'), String(d.flow_count)) : ''}
                    ${d.dumped.length ? more('Dropped and dumped files', long(['Name', 'Kind', 'SHA-256'], d.dumped, f => `<tr><td class="sbx-name">${esc(f.name || f.path || NONE)}</td><td>${esc(f.kind || NONE)}</td><td class="vtr-mono">${esc(f.sha256 || f.md5 || NONE)}</td></tr>`, 'file', 'files'), String(d.dumped_count)) : ''}
                    ${d.signatures.length ? more('Signatures of this task', signatures(d.signatures, 0), String(d.signatures.length)) : ''}${errorList(d.errors)}`)}`;
        },
        evidence: r => [['Analysis ID', r.id], ['File or address', r.name], ['Triage score', r.score === null ? 'No score' : `${r.score}/10 (${MEANING(r.score)}, Triage's own rating)`], ['Malware families', r.families.join(', ')], ['Status', r.status], ['Submitted', r.date], ['SHA-256', plain(r.report?.hashes).sha256], ['Matched indicator', r.report?.match], ['ATT&CK techniques', list(r.report?.ttps).join(', ')], ['Signatures', list(r.report?.signatures).map(s => s.name || s.label).slice(0, 25).join('; ')], ['Ransom note families', uniq(list(r.report?.ransom_notes).map(x => x.family)).join(', ')], ['Ransom note contacts', uniq(list(r.report?.ransom_notes).flatMap(x => [...list(x.emails), ...list(x.urls), ...list(x.contact)])).join(', ')], ['Ransom note wallets', uniq(list(r.report?.ransom_notes).flatMap(x => list(x.wallets))).join(', ')], ['Environments', uniq(list(r.report?.tasks).map(t => t.platform)).join(', ')], ['Access', r.private ? 'Private to the Triage account that ran this lookup' : '']],
    };
    const behavioralOf = n => list(n.tasks).filter(t => t.kind !== 'static' && t.id);

    // ---- Hybrid Analysis ----
    const VERDICT = { malicious: 'high', suspicious: 'medium' };
    const verdictBadge = v => has(v) ? M.badge(VERDICT[String(v).toLowerCase()] || 'neutral', sentence(v), 'Verdict by Hybrid Analysis') : `<span class="vtr-muted">${NONE}</span>`;
    const haScore = v => num(v) === null ? '' : `${v}/100`;
    const haItems = data => list(data.reports).flatMap(x => Array.isArray(x?.reports) && !x.job_id ? x.reports.map(r => ({ ...r, sha256: r.sha256 || list(x.sha256s)[0] })) : Array.isArray(x?.result) ? x.result : [x]).filter(x => x && typeof x === 'object');
    function hybridRows(data) {
        const norm = plain(data.normalized), old = !data.collected_at, view = viewOf(data), source = !old && list(norm.reports).length ? norm.reports : haItems(data);
        return source.map(b => {
            const id = String(b.id || b.job_id || ''), full = view.reports.get(id), s = plain(full?.summary), pick = (...v) => v.find(has) ?? '';
            const sha = String(pick(s.sha256, b.sha256, plain(norm.sample).sha256)), score = num(s.threat_score) ?? num(b.threat_score);
            return { id, report: full || null, sha, name: pick(s.submit_name, b.filename, b.submit_name), env: pick(s.environment_description, b.environment, b.environment_description, b.environment_id ? `Environment ${b.environment_id}` : ''), date: pick(s.analysis_start_time, b.analysis_time, b.analysis_start_time),
                score, verdict: pick(s.verdict, b.verdict), families: uniq([pick(s.vx_family, b.vx_family)]), status: pick(s.state, b.state), error: pick(b.error_type, s.error_type), type: pick(b.file_type, b.type), url: /^[0-9a-f]{64}$/i.test(sha) ? `https://hybrid-analysis.com/sample/${sha.toLowerCase()}${/^[0-9a-f]{24}$/i.test(id) ? `/${id}` : ''}` : '' };
        }).filter(r => r.id || r.sha).filter((r, i, all) => !r.id || all.findIndex(x => x.id === r.id) === i);
    }
    const isFile = data => plain(data.normalized).query_kind === 'hash';
    const hybrid = {
        label: 'Hybrid Analysis', key: 'ioc_ha_key', title: 'Sandbox Reports', noun: ['report', 'reports'], rows: hybridRows, id: 'Report ID',
        /** The hash search gives no date, score or family. Those columns appear only when the search itself has the values. */
        columns: data => { const found = P => list(plain(data.normalized).reports).concat(haItems(data)).some(P); return { env: 'Environment', ...(found(b => has(b.analysis_time) || has(b.analysis_start_time)) ? { date: 'Analysis date' } : {}), ...(found(b => num(b.threat_score) !== null) ? { score: 'Threat score' } : {}), verdict: 'Verdict', ...(found(b => has(b.vx_family)) ? { family: 'Malware family' } : {}), status: 'Status' }; },
        cells(r) {
            const on = this.columns(r.data), extra = [!on.date && stamp(r.date), !on.score && r.report && (haScore(r.score) ? `Score ${haScore(r.score)}` : 'No score reported'), !on.family && r.report && (r.families.join(', ') || 'No family named')].filter(Boolean).join(', ');
            return `<td class="sbx-name"><strong>${esc(r.env || NONE)}</strong><small class="tfx-desc">${r.name ? `${esc(r.name)} ` : ''}<code>${esc(r.id || r.sha)}</code></small>${extra ? `<small class="tfx-desc">${esc(extra)}</small>` : ''}</td>${on.date ? `<td>${esc(stamp(r.date) || NONE)}</td>` : ''}${on.score ? `<td>${esc(haScore(r.score) || NONE)}</td>` : ''}<td>${verdictBadge(r.verdict)}</td>${on.family ? `<td>${esc(r.families.join(', ') || 'None named')}</td>` : ''}<td>${esc(sentence(String(r.status || NONE).toLowerCase()))}${r.error ? `<small class="tfx-desc">${esc(sentence(r.error))}</small>` : ''}</td>`;
        },
        hint: data => { const on = hybrid.columns(data), missing = [!on.date && 'date', !on.score && 'score', !on.family && 'malware family'].filter(Boolean); return missing.length ? `The search does not list the ${missing.join(', ').replace(/, ([^,]*)$/, ' and $1')} of each report. View Details loads what the report has, with one request.` : ''; },
        summary(data, all) {
            const a = plain(plain(data.normalized).assessment), old = !data.collected_at, scores = [...all.map(r => r.score), old ? null : num(a.threat_score)].filter(s => s !== null), verdicts = uniq(all.map(r => r.verdict)), families = uniq([...list(a.families), ...all.flatMap(r => r.families)]);
            return `${rows([['Matching reports', num(data.total) !== null && data.total > all.length ? `${data.total.toLocaleString()} found, ${all.length} listed` : String(all.length)], ['File verdict', isFile(data) && a.verdict ? { html: verdictBadge(a.verdict) } : ''], ['Highest threat score', scores.length ? `${Math.max(...scores)}/100` : 'Not reported'],
                    ['Report verdicts', verdicts.length ? { html: verdicts.map(verdictBadge).join(' ') } : 'Not reported'], ['Malware families', families.join(', ') || 'None named'], ['Antivirus detection', !old && num(a.av_detect) !== null ? `${a.av_detect}%` : ''], ['Completed', all.some(r => r.status) ? `${all.filter(r => /^success$/i.test(r.status)).length} of ${all.length}` : '']])}
                ${verdicts.length > 1 ? note('The reports have different verdicts. Compare their environments and dates.') : ''}${note('Verdicts and scores are those of Hybrid Analysis, not a probability. A low score does not show that a file is benign, and several runs of one file are not independent confirmation.')}${data.partial ? problem(data.partial) : ''}
                ${all.length ? '' : problem('Hybrid Analysis knows this file but lists no sandbox report for it.')}`;
        },
        info(data) {
            if (!isFile(data)) return '';
            const s = plain(plain(data.normalized).sample), a = plain(plain(data.normalized).assessment), scanners = list(plain(data.normalized).scanners);
            return `${rows([['File name', s.filename], ['File type', s.file_type], ['File size', size(s.file_size)], ['Architecture', s.architecture], ['Last submitted', stamp(s.submitted_at)], ['Tags', tags(a.tags)], ['Other names', names(list(s.other_names), 5)]])}${rows(hashRows(s))}
                ${scanners.length ? more('Antivirus and multiscan results', table(['Scanner', 'Status', 'Detections'], scanners.map(x => `<tr><td>${esc(x.name)}</td><td>${esc(sentence(x.status || NONE))}</td><td>${num(x.positives) !== null && num(x.total) !== null ? `${x.positives} of ${x.total}` : num(x.percent) !== null ? `${x.percent}%` : NONE}</td></tr>`).join('')), String(scanners.length), scanners.length <= 10) : ''}`;
        },
        async load(r, data) { const report = await post('ha-report', { report_id: r.id, ha_key: localStorage.getItem(this.key) || '' }); viewOf(data).reports.set(r.id, report); return report; },
        need: r => !r.report,
        tabs: r => { const s = plain(r.report?.summary), sigs = list(s.signatures).length, t = list(s.mitre_attcks).length; return { overview: 'Overview', static: s.imphash || s.entrypoint || list(s.certificates).length || list(s.type_short).length || s.subsystem ? 'Static Analysis' : '', behavior: list(s.processes).length || list(s.domains).length || list(s.hosts).length || list(s.extracted_files).length ? 'Behavioral Findings' : '', signatures: sigs ? `Signatures (${sigs})` : '', attack: t ? `MITRE ATT&CK (${t})` : '' }; },
        panel(tab, r) {
            const s = plain(r.report.summary), state = plain(r.report.state), files = list(s.extracted_files), certs = list(s.certificates), procs = list(s.processes);
            const level = v => ({ 2: M.badge('high', 'Malicious'), 1: M.badge('medium', 'Suspicious') }[v] || '');
            if (tab === 'overview') {
                if (!Object.keys(s).length) return `${problem('This report belongs to an archive or container. Hybrid Analysis has reports only for the files inside it.')}${long(['Report ID', 'Verdict'], list(state.related_reports), x => `<tr><td><code>${esc(x.job_id || x.id || x.sha256 || NONE)}</code></td><td>${verdictBadge(x.verdict)}</td></tr>`, 'report', 'reports')}`;
                const submissions = list(s.submissions);
                return `${rows([['File or address', s.submit_name || s.target_url], ['Report ID', code(r.id, 'report ID'), true], ['Environment', r.env], ['Verdict', { html: verdictBadge(s.verdict) }], ['Threat score', haScore(num(s.threat_score)) || 'Not reported'], ['Threat level', num(s.threat_level) === null ? '' : String(s.threat_level)], ['Malware family', s.vx_family || 'None named'], ['Antivirus detection', num(s.av_detect) === null ? 'Not reported' : `${s.av_detect}%`],
                        ['Status', sentence(String(s.state || NONE).toLowerCase())], ['Analysis started', stamp(s.analysis_start_time)], ['File type', s.type], ['File size', size(s.size)], ['Tags', tags(uniq([...list(s.classification_tags), ...list(s.tags)]))]])}${rows(hashRows(s))}
                    ${submissions.length ? more('Submissions', long(['Name or address', 'Submitted'], submissions, x => `<tr><td class="sbx-name">${esc(x.filename || x.url || NONE)}</td><td>${esc(stamp(x.created_at) || NONE)}</td></tr>`, 'submission', 'submissions'), String(submissions.length)) : ''}${errorList([...list(s.warnings).map(String), ...(s.error_type || s.error_origin ? [[s.error_type, s.error_origin].filter(has).map(sentence).join(', ')] : [])])}`;
            }
            if (tab === 'static') return `${rows([['Short type', list(s.type_short).join(', ')], ['Subsystem', s.subsystem], ['Entry point', [s.entrypoint, s.entrypoint_section].filter(has).join(' in '), true], ['Image base', s.image_base, true], ['Required system version', num(s.major_os_version) === null ? '' : `${s.major_os_version}.${s.minor_os_version ?? 0}`], ['File characteristics', list(s.image_file_characteristics).join(', ')], ['DLL characteristics', list(s.dll_characteristics).join(', ')], ['Certificate check', certs.length ? s.certificates_validation_message || (s.is_certificates_valid === true ? 'Valid' : s.is_certificates_valid === false ? 'Not valid' : '') : '']])}
                ${certs.length ? `${heading('Certificates')}${long(['Owner', 'Issuer', 'Valid', 'Serial number'], certs, c => `<tr><td>${esc(c.owner || NONE)}</td><td>${esc(c.issuer || NONE)}</td><td>${esc([c.valid_from, c.valid_until].filter(has).join(' to ') || NONE)}</td><td class="vtr-mono">${esc(c.serial_number || NONE)}</td></tr>`, 'certificate', 'certificates')}` : ''}`;
            if (tab === 'signatures') return signatures([...list(s.signatures)].sort((a, b) => (b.threat_level || 0) - (a.threat_level || 0)).slice(0, 200).map(x => ({ name: x.name, category: x.category, description: x.description, ttp: [x.attck_id].filter(has), badge: level(x.threat_level) || M.badge('neutral', sentence(x.threat_level_human || 'Informative')) })), s.signatures.length);
            if (tab === 'attack') return long(['Technique', 'Tactic', 'Indicators'], list(s.mitre_attcks), t => `<tr><td>${technique(t.attck_id)}<small class="tfx-desc">${esc(t.technique || '')}</small></td><td>${esc(t.tactic || NONE)}</td><td>${esc([['malicious', t.malicious_identifiers_count], ['suspicious', t.suspicious_identifiers_count], ['informative', t.informative_identifiers_count]].filter(([, n]) => n).map(([k, n]) => `${n} ${k}`).join(', ') || NONE)}</td></tr>`, 'technique', 'techniques');
            return `${rows([['Processes', num(s.total_processes) === null ? '' : String(s.total_processes)], ['Network connections', num(s.total_network_connections) === null ? '' : String(s.total_network_connections)], ['Contacted domains', names(list(s.domains))], ['Contacted hosts', names(list(s.hosts))], ['Hosts marked as compromised', names(list(s.compromised_hosts))]])}
                ${procs.length ? more('Processes', long(['Process', 'Antivirus'], procs, p => `<tr><td class="sbx-name"><strong>${esc(p.name || NONE)}</strong>${p.command_line ? `<small class="tfx-desc"><code>${esc(p.command_line)}</code></small>` : ''}</td><td>${num(p.av_matched) !== null && num(p.av_total) !== null ? `${p.av_matched} of ${p.av_total}` : NONE}</td></tr>`, 'process', 'processes'), String(procs.length), true) : ''}
                ${files.length ? more('Extracted files', long(['File', 'Rating', 'SHA-256'], files, f => `<tr><td class="sbx-name"><strong>${esc(f.name || NONE)}</strong><small class="tfx-desc">${esc(f.file_path || '')}</small></td><td>${esc(sentence(f.threat_level_readable || NONE))}</td><td class="vtr-mono">${esc(f.sha256 || NONE)}</td></tr>`, 'file', 'files'), String(files.length)) : ''}`;
        },
        evidence: r => { const s = plain(r.report?.summary); return [['Report ID', r.id], ['File or address', r.name], ['Verdict', r.verdict ? `${r.verdict} (Hybrid Analysis)` : ''], ['Threat score', haScore(r.score)], ['Malware family', r.families.join(', ')], ['Environment', r.env], ['Status', r.status], ['Analysis date', r.date], ['SHA-256', r.sha], ['ATT&CK techniques', list(s.mitre_attcks).map(t => t.attck_id).filter(has).join(', ')], ['Signatures', list(s.signatures).filter(x => x.threat_level > 0).map(x => x.name).slice(0, 25).join('; ')]]; },
    };
    const PROVIDER = { triage, 'hybrid-analysis': hybrid };

    // ---- Explorer ----
    const views = new WeakMap();
    function viewOf(data) { if (!views.has(data)) views.set(data, { q: '', sort: '', down: true, page: 1, reports: new Map(), extra: [], next: undefined, problem: '' }); return views.get(data); }
    const nextOf = data => viewOf(data).next ?? data.next ?? '';
    const rowsOf = (P, data) => P.rows(data).map(r => ({ ...r, data }));
    function shownRows(P, data) {
        const v = viewOf(data), words = v.q.toLowerCase().split(/\s+/).filter(Boolean), value = r => v.sort === 'family' ? r.families.join() : v.sort === 'date' ? Date.parse(r.date) || null : r[v.sort];
        const found = rowsOf(P, data).filter(r => { const text = [r.name, r.id, r.env, r.verdict, r.status, r.sha, ...r.families, ...list(plain(r.report?.malware).tags)].join(' ').toLowerCase(); return words.every(w => text.includes(w)); });
        if (!v.sort) return found;
        return found.sort((a, b) => { const x = value(a), y = value(b); if (!has(x) || !has(y)) return has(y) - has(x); return (typeof x === 'number' ? x - y : String(x).localeCompare(String(y))) * (v.down ? -1 : 1); });
    }
    function explorer(name, data) {
        const P = PROVIDER[name], v = viewOf(data), shown = shownRows(P, data), pages = Math.max(1, Math.ceil(shown.length / SIZE)), page = v.page = Math.min(v.page, pages), from = (page - 1) * SIZE, part = shown.slice(from, from + SIZE), missing = name === 'triage' ? part.filter(r => !r.report && (!r.status || r.status === 'reported')) : [];
        const nav = (n, label, off) => `<button type="button" class="sigma-btn-secondary hd-small" data-sbx="page" data-page="${n}"${off ? ' disabled' : ''}>${label}</button>`;
        const head = Object.entries(P.columns ? P.columns(data) : P.sorts).map(([id, label]) => `<th scope="col" aria-sort="${v.sort !== id ? 'none' : v.down ? 'descending' : 'ascending'}"><button type="button" class="sbx-sort" data-sbx="sort" data-sort="${id}">${label}${v.sort === id ? icon(v.down ? 'arrow_downward' : 'arrow_upward') : ''}</button></th>`).join('');
        return `${shown.length ? `<div class="hd-table-wrap"><table class="hd-table vtr-table sbx-table"><thead><tr>${head}<th scope="col"><span class="sr-only">Actions</span></th></tr></thead><tbody>${part.map(r => `<tr>${P.cells(r)}<td><div class="sbx-actions">${r.id ? `<button type="button" class="sigma-btn-secondary hd-small" data-sbx="open" data-id="${esc(r.id)}">View Details</button>` : ''}${r.url ? `<a class="sgm-icon-btn" href="${esc(r.url)}" target="_blank" rel="noopener noreferrer" title="Open the original report" aria-label="Open the original report in ${P.label}">${icon('open_in_new')}</a>` : ''}</div></td></tr>`).join('')}</tbody></table></div>` : note(`No ${P.noun[0]} matches this filter.`)}
            <div class="sigma-pagination-bar otr-pager" style="display:flex"><span class="sigma-pagination-info" role="status">${shown.length ? `Showing ${from + 1}-${Math.min(from + SIZE, shown.length)} of ${count(shown.length, ...P.noun)}${nextOf(data) ? ' loaded so far' : ''}` : ''}</span>${pages > 1 ? `<div class="sigma-pagination-controls">${nav(page - 1, 'Prev', page === 1)}<span>Page ${page} of ${pages}</span>${nav(page + 1, 'Next', page === pages)}</div>` : ''}</div>
            ${v.problem ? problem(v.problem) : ''}${missing.length || nextOf(data) ? `<div class="vtr-rel-head aip-period">${missing.length ? `<button type="button" class="sigma-btn-secondary hd-small" data-sbx="scores"${v.busy ? ' disabled' : ''}>${icon('download')} Load Reports of This Page</button>` : ''}${nextOf(data) ? `<button type="button" class="sigma-btn-secondary hd-small" data-sbx="more"${v.busy ? ' disabled' : ''}>${icon('add')} Load More Results</button>` : ''}<span class="vtr-note" role="status">${v.busy || (missing.length ? `Uses ${count(missing.length, 'request')}.` : 'Uses one request.')}</span></div>` : ''}`;
    }
    const card = (title, symbol, html, attrs = '') => ({ title, icon: symbol, html: `<div class="vtr vt-details-grid"${attrs}>${html}</div>` });
    function sections(name, data, { at }) {
        const P = PROVIDER[name], all = rowsOf(P, data), info = P.info(data), quota = plain(data.quota);
        if (!all.length && !list(plain(data.normalized).known_sha256).length) return [];
        return [card(`${P.title} Summary`, 'description', P.summary(data, all), ` data-sbx-part="summary" data-sbx-source="${name}"`), ...(info ? [card('Sample Information', 'fingerprint', info)] : []),
            ...(all.length ? [card(P.title, 'list_alt', `<div class="vtr-rel-head"><input type="search" class="hd-input sbx-filter" data-sbx-filter placeholder="Filter loaded ${P.noun[1]}" aria-label="Filter loaded ${P.noun[1]}" value="${esc(viewOf(data).q)}"></div>${P.hint?.(data) ? note(P.hint(data)) : ''}<div data-sbx-part="table">${explorer(name, data)}</div>`, ` data-sbx-source="${name}"`)] : []),
            card('Source and Provenance', 'database', `${rows([['Provider', P.label], ['Collected by MANTIS', stamp(data.collected_at || at)], ['Answer', data.from_cache === true ? 'Saved answer of an earlier lookup' : data.collected_at ? 'Requested for this lookup' : 'Saved by an earlier version of MANTIS'], ['Requests used', list(quota.windows).map(w => `${num(w.used) === null ? 'Limit' : `${w.used.toLocaleString()} of`} ${w.limit.toLocaleString()} each ${w.window}`).join(', ')], ['Usage stated by the provider', stamp(quota.stated_at)]])}`)];
    }
    const contextOf = node => { const host = node.closest('[data-sbx-source]'), block = node.closest('.result-block'); if (!host || !block) return null; const name = host.dataset.sbxSource, run = window.IocSearch.runFor(block); return { name, P: PROVIDER[name], block, run, data: run.results[name] }; };
    function redraw({ name, P, block, data }) {
        const target = block.querySelector(`[data-sbx-source="${name}"] [data-sbx-part="table"]`), summary = block.querySelector(`[data-sbx-part="summary"][data-sbx-source="${name}"]`);
        if (target) target.innerHTML = explorer(name, data);
        if (summary) summary.innerHTML = P.summary(data, rowsOf(P, data));
    }

    // ---- Details ----
    /** Loads a part of a report once while the window is open. */
    function lazy(modal, key, load, render) {
        const saved = modal.cache.get(key);
        if (saved?.data) return render(saved.data);
        if (saved?.error) return `${problem(saved.error)}<button type="button" class="sigma-btn-secondary hd-small" data-sbx-retry="${esc(key)}">${icon('refresh')} Try Again</button>`;
        if (!saved) { modal.cache.set(key, {}); load().then(data => modal.cache.set(key, { data }), error => modal.cache.set(key, { error: error.message })).then(modal.draw); }
        return note('Loading the report');
    }
    function openDetails(ctx, id) {
        const { P, data, run } = ctx, find = () => rowsOf(P, data).find(r => r.id === id), modal = { cache: new Map(), tab: 'overview', task: '', draw: () => {} }, row = find();
        const box = M.openModal({ title: `${P.label} ${P.noun[0] === 'report' ? 'Report' : 'Analysis'}`, body: '<div class="vtr vt-details-grid"></div>', footer: `${row.url ? `<a class="sigma-btn-secondary" href="${esc(row.url)}" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} Open Original Report</a>` : ''}<button type="button" class="sigma-btn-primary" data-sbx-case disabled>${icon('add')} Add to Case</button>` });
        box.classList.add('mantis-modal-wide', 'sbx-modal');
        const body = box.querySelector('.vtr');
        modal.draw = () => {
            if (!box.isConnected) return;
            const r = find();
            if (P.need(r)) { body.innerHTML = lazy(modal, 'report', () => P.load(r, data, run).then(report => { redraw(ctx); return report; }), () => ''); if (!P.need(find())) modal.draw(); return; }
            box.querySelector('[data-sbx-case]').disabled = false;
            const tabs = Object.entries(P.tabs(r)).filter(([, label]) => label), tab = tabs.some(([t]) => t === modal.tab) ? modal.tab : 'overview', focused = body.contains(document.activeElement) && document.activeElement.dataset.sbxTab;
            body.innerHTML = `<div class="mantis-tabs pdr-switch mbz-tabs" role="group" aria-label="Report sections">${tabs.map(([t, label]) => `<button type="button" data-sbx-tab="${t}" aria-pressed="${t === tab}">${esc(label)}</button>`).join('')}</div>${P.panel(tab, r, run, modal) || note('The report has no data for this section.')}`;
            if (focused) body.querySelector(`[data-sbx-tab="${focused}"]`)?.focus();
        };
        box.addEventListener('click', event => {
            const tab = event.target.closest('[data-sbx-tab]'), retry = event.target.closest('[data-sbx-retry]');
            if (tab) { modal.tab = tab.dataset.sbxTab; modal.draw(); }
            if (retry) { modal.cache.delete(retry.dataset.sbxRetry); modal.draw(); }
            if (event.target.closest('.pivot-keyword-link')) box.mantisClose(true);
            if (event.target.closest('[data-sbx-case]')) addToCase(ctx, find());
        });
        box.addEventListener('change', event => { if (event.target.matches('[data-sbx-task]')) { modal.task = event.target.value; modal.draw(); } });
        modal.draw();
    }
    function addToCase({ name, P, run, data }, r) {
        const T = window.CaseTools, at = r.report?.collected_at || data.collected_at || run.sources.get(name)?.at;
        const snapshot = Object.fromEntries([['Searched indicator', run.indicator], ...P.evidence(r)].filter(([, v]) => has(v)).map(([k, v]) => [k, String(v).slice(0, 1000)]));
        T.addToCase({ open: 'indicators', items: [T.iocItem(run.indicator, `${r.private ? 'This analysis is private to your Triage account, and everyone with access to the case will see the evidence. ' : ''}A new indicator starts with the assessment Unknown. An existing one is linked and keeps its assessment.`),
            T.evidenceItem({ kind: 'intelligence', title: `${P.label} ${P.noun[0]} ${r.id}`, source: P.label, record_id: `${name}:${r.id}`, url: r.url, published_at: String(r.date || '').slice(0, 10), collected_at: at ? new Date(at).toISOString() : undefined, snapshot })] });
    }

    document.addEventListener('input', event => {
        if (!event.target.matches?.('[data-sbx-filter]')) return;
        const ctx = contextOf(event.target);
        Object.assign(viewOf(ctx.data), { q: event.target.value, page: 1 });
        ctx.block.querySelector(`[data-sbx-source="${ctx.name}"] [data-sbx-part="table"]`).innerHTML = explorer(ctx.name, ctx.data);
    });
    document.addEventListener('click', async event => {
        const button = event.target.closest?.('[data-sbx]'), ctx = button && contextOf(button);
        if (!ctx) return;
        const { P, data } = ctx, v = viewOf(data), act = button.dataset.sbx;
        if (act === 'open') return openDetails(ctx, button.dataset.id);
        if (act === 'page') v.page = Number(button.dataset.page);
        if (act === 'sort') { const id = button.dataset.sort; v.down = v.sort === id ? !v.down : ['score', 'date'].includes(id); v.sort = id; v.page = 1; }
        if (act === 'page' || act === 'sort') { redraw(ctx); if (act === 'sort') ctx.block.querySelector(`[data-sbx-source="${ctx.name}"] [data-sort="${v.sort}"]`)?.focus(); return; }
        v.problem = '';
        if (act === 'more') {
            v.busy = 'Loading more results'; redraw(ctx);
            try { const got = await post('triage-search', { query: data.query, offset: nextOf(data), triage_key: localStorage.getItem(P.key) || '' }); v.extra.push(...list(got.data)); v.next = got.next || ''; } catch (error) { v.problem = `More results could not be loaded: ${error.message}`; }
        } else {
            const page = shownRows(P, data).slice((v.page - 1) * SIZE, v.page * SIZE).filter(r => !r.report && (!r.status || r.status === 'reported'));
            for (const [i, r] of page.entries()) {
                v.busy = `Loading report ${i + 1} of ${page.length}`; redraw(ctx);
                try { await P.load(r, data, ctx.run); } catch (error) { v.problem = `A report could not be loaded: ${error.message}`; if (/\b(401|403|429)\b/.test(error.message)) break; }
            }
        }
        v.busy = '';
        redraw(ctx);
    });

    window.IocSandbox = { sections };
})();

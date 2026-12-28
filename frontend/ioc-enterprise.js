/**
 * Commercial sources in an IOC lookup: CrowdStrike, Recorded Future and Google Threat Intelligence.
 * Scores and words are those of the provider. MANTIS does not combine or convert them.
 * More records are requested only by a click. They stay on the page and are not added to the saved lookup.
 */
(() => {
    const M = window.MantisUtils, esc = M.escapeHtml;
    const { rows, more, table, copyBtn, external, list, plain, has, count, sentence } = window.IocVirusTotal.ui;
    const IDS = ['crowdstrike_intel', 'recorded_future_intel'];
    const NAMES = { crowdstrike_intel: 'CrowdStrike', recorded_future_intel: 'Recorded Future', gti: 'Google Threat Intelligence' };
    const na = '<span class="vtr-na">Not reported</span>';
    const day = value => value && !Number.isNaN(Date.parse(value)) ? window.IocSearch.dateTime(value) : value || '';
    const tags = values => list(values).length ? { html: `<span class="vtr-tags">${list(values).map(v => `<span class="vtr-tag">${esc(v)}</span>`).join('')}</span>` } : '';
    const code = value => value ? `<span class="tfx-value"><code>${esc(value)}</code>${copyBtn(value, 'value')}</span>` : '';
    const note = text => `<p class="vtr-note">${esc(text)}</p>`;
    // AI requests leave out everything in an element with data-ai-withheld.
    const wrap = parts => parts.filter(([, , body]) => body && body.trim()).map(([title, icon, body]) => ({ title, icon, html: `<div class="vtr vt-details-grid" data-ai-withheld>${body}</div>` }));
    /** A button that asks for more records. The answer replaces it. */
    const lazy = (provider, pivot, label, text, data = {}) => `<div class="ent-more" data-ent="${provider}" data-pivot="${pivot}" data-ids="${esc(JSON.stringify(data.ids || []))}" data-id="${esc(data.id || '')}" aria-live="polite">${text ? note(text) : ''}<button type="button" class="sigma-btn-secondary hd-small" data-ent-act>${esc(label)}</button></div>`;
    const PRIVATE = 'Licensed to your account. This record is not saved, exported or sent to AI services.';

    // ---- CrowdStrike ----
    const CONFIDENCE = { high: 'critical', medium: 'medium', low: 'low', unverified: 'neutral' };
    function crowdstrike(data, { indicator, type }) {
        const parts = list(data.indicators).map((r, i) => [i ? `Indicator ${i + 1}` : 'Indicator', 'shield', `${rows([
            ['Malicious confidence', r.malicious_confidence ? { html: M.badge(CONFIDENCE[r.malicious_confidence] || 'neutral', sentence(r.malicious_confidence)) } : ''], ['Type', { ip_address: 'IP address', ip_address_block: 'IP range', url: 'URL', hash_md5: 'MD5', hash_sha1: 'SHA-1', hash_sha256: 'SHA-256' }[r.type] || sentence(r.type || '')], ['Published', day(r.published)], ['Last updated', day(r.updated)],
            ['Actors', tags(r.actors)], ['Malware families', tags(r.malware_families)], ['Kill chain', tags(list(r.kill_chains).map(sentence))], ['Threat types', tags(r.threat_types)], ['Targets', tags(r.targets)], ['Vulnerabilities', tags(r.vulnerabilities)]])}
            ${list(r.labels).length ? more('Labels', `<ul class="vtr-names">${r.labels.map(l => `<li>${esc(l)}</li>`).join('')}</ul>`, String(r.labels.length), r.labels.length <= 10) : ''}
            ${list(r.relations).length ? more('Related indicators', table(['Type', 'Value'], r.relations.map(x => `<tr><td>${esc(x.type) || na}</td><td>${code(x.value)}</td></tr>`).join('')), String(r.relations.length), r.relations.length <= 10) : ''}
            ${note(`CrowdStrike gives a word for its confidence and no score. ${PRIVATE}`)}`]);
        const reports = [...new Set(list(data.indicators).flatMap(r => list(r.reports)))];
        if (reports.length) parts.push(['Reports', 'article', lazy('crowdstrike_intel', 'reports', 'Load Report Titles', `${count(reports.length, 'report')} of CrowdStrike ${reports.length === 1 ? 'names' : 'name'} this indicator. MANTIS shows title, date and link, never the text.`, { ids: reports.slice(0, 20) })]);
        if (type === 'hash' && /^[0-9a-f]{64}$/i.test(indicator || '')) parts.push(['Sandbox Reports', 'inventory_2', lazy('crowdstrike_intel', 'sandbox', 'Look for Existing Reports', 'Reports that already exist in your CrowdStrike account. MANTIS never submits a file.')]);
        return wrap(parts);
    }

    // ---- Recorded Future ----
    const LEVEL = { 1: 'neutral', 2: 'medium', 3: 'high', 4: 'critical' };
    function recordedFuture(data) {
        const risk = plain(data.risk), evidence = list(risk.evidence), fixes = evidence.filter(e => e.mitigation), entity = plain(data.entity).id;
        const label = (level, text) => text ? M.badge(LEVEL[level] || 'neutral', text) : '';
        const row = e => `<tr><td><strong>${esc(e.rule)}</strong></td><td>${label(e.criticality, e.criticality_label) || na}</td><td>${esc(day(e.timestamp)) || na}</td><td>${esc(e.evidence) || na}</td></tr>`;
        const sorted = [...evidence].sort((a, b) => (b.criticality || 0) - (a.criticality || 0)), heads = ['Rule', 'Criticality', 'Time', 'Evidence'];
        return wrap([
            ['Risk', 'shield', `${rows([['Risk score', has(risk.score) ? { html: `<strong>${esc(risk.score)}</strong> of 99 ${label(risk.criticality, risk.criticality_label)}` } : ''], ['Rules triggered', risk.risk_string], ['First seen', day(data.first_seen)], ['Last seen', day(data.last_seen)],
                ['Threat lists', tags(data.threat_lists)], ['ATT&CK mapping', tags(data.techniques)], ['Intelligence Card', data.intel_card ? { html: external(data.intel_card, 'Open in Recorded Future') } : '']])}
                ${fixes.length ? `<div class="ent-mitigation">${M.icon('info')}<div><strong>Reasons against a high risk</strong>${fixes.map(e => `<p>${esc(e.mitigation)} <small>${esc(e.rule)}</small></p>`).join('')}</div></div>` : ''}${note(PRIVATE)}`],
            ['Evidence', 'checklist', evidence.length ? `${table(heads, sorted.slice(0, 10).map(row).join(''))}${sorted.length > 10 ? more('More evidence', table(heads, sorted.slice(10).map(row).join('')), String(sorted.length - 10)) : ''}` : ''],
            ['Risk History', 'timeline', lazy('recorded_future_intel', 'history', 'Load Risk History', 'Score of the last 90 days. Uses one request, or two when the ID of the indicator is not known.', { id: entity })],
            ['Links', 'hub', lazy('recorded_future_intel', 'links', 'Load Links', 'Entities that Recorded Future connects with this indicator. Uses one request, or two when the ID of the indicator is not known.', { id: entity })],
            ['Related Entities', 'lan', list(data.related).filter(g => list(g.entities).length).map(g => more(sentence(g.type.replace(/^Related/, '').replace(/([a-z])([A-Z])/g, '$1 $2')), table(['Name', 'References'], g.entities.map(e => `<tr><td>${esc(e.name) || na}</td><td>${has(e.count) ? esc(Number(e.count).toLocaleString()) : na}</td></tr>`).join('')), String(g.entities.length), g.entities.length <= 10)).join('')],
            ['Analyst Notes', 'article', list(data.notes).length ? `${table(['Title', 'Topic', 'Published', ''], data.notes.map(n => `<tr><td>${esc(n.title) || na}</td><td>${esc(n.topic) || na}</td><td>${esc(day(n.published)) || na}</td><td>${external(n.url, 'Open')}</td></tr>`).join(''))}${note('References only. Read the text in Recorded Future.')}` : ''],
            ['Sightings', 'visibility', list(data.sightings).length ? table(['Source', 'Title', 'Published'], data.sightings.map(s => `<tr><td>${esc(s.source) || na}</td><td>${esc(s.title) || na}</td><td>${esc(day(s.published)) || na}</td></tr>`).join('')) : ''],
        ]);
    }

    // ---- Google Threat Intelligence, a part of the VirusTotal result ----
    const plainWord = text => sentence(String(text || '').replace(/^(VERDICT|SEVERITY)_/, '').toLowerCase());
    const VERDICT = { Malicious: 'critical', Suspicious: 'medium', Benign: 'low' }, SEVERITY = { High: 'critical', Medium: 'medium', Low: 'low' };
    const RELATIONS = [['related_threat_actors', 'Threat Actors'], ['related_malware_families', 'Malware Families'], ['related_campaigns', 'Campaigns'], ['related_reports', 'Reports'], ['collections', 'Collections']];
    function gti(vt, type) {
        const a = plain(vt?.gti_assessment), verdict = plainWord(a.verdict), severity = plainWord(a.severity), live = window.MantisEnterprise?.live();
        // The other relation list of the page already has actors, except for files, and collections, except for domains and URLs.
        const relations = RELATIONS.filter(([id]) => id === 'related_threat_actors' ? type === 'hash' : id !== 'collections' || type === 'domain' || type === 'url');
        return wrap([
            ['Google Threat Intelligence Assessment', 'shield', a.verdict || has(a.threat_score) ? `${rows([['Verdict', verdict ? { html: M.badge(VERDICT[verdict] || 'neutral', verdict) } : ''], ['Severity', severity ? { html: M.badge(SEVERITY[severity] || 'neutral', severity) } : ''],
                ['Threat score', has(a.threat_score) ? `${a.threat_score} of 100` : ''], ['Description', a.description], ['Contributing factors', tags(list(a.factors).map(sentence))]])}
                ${note(`This is not a second opinion: Google also uses the engine results of VirusTotal. ${PRIVATE}`)}` : a.not_saved ? note('This lookup had an assessment. Its license does not allow saving it. Search again to see it.') : ''],
            ['Google Threat Intelligence Relations', 'hub', live && vt?.data ? `${note('Each button sends one request with your VirusTotal key and needs a GTI license.')}<div class="ent-lazy-list">${relations.map(([id, label]) => lazy('gti', id, label, '')).join('')}${type === 'hash' ? lazy('gti', 'behaviour_mitre_trees', 'ATT&CK Techniques in Sandboxes', '') : ''}</div>` : ''],
        ]);
    }

    // ---- Answers to a click ----
    const VIEWS = {
        reports: r => table(['Title', 'Type', 'Published', ''], r.map(x => `<tr><td>${esc(x.title) || na}</td><td>${esc(x.type) || na}</td><td>${esc(day(x.published)) || na}</td><td>${external(x.url, 'Open')}</td></tr>`).join('')),
        sandbox: r => r.map(x => `${rows([['Verdict', x.verdict], ['Created', day(x.created)], ['Malware families', tags(x.malware_families)]])}
            ${list(x.runs).map(run => `${rows([['Environment', run.environment], ['Result', run.verdict], ['Threat score', has(run.threat_score) ? `${run.threat_score} of 100` : ''], ['File type', run.file_type], ['Domains', tags(run.domains)], ['Hosts', tags(run.hosts)]])}
                ${list(run.techniques).length ? more('ATT&CK techniques', table(['ID', 'Tactic', 'Technique'], run.techniques.map(t => `<tr><td class="vtr-mono">${esc(t.id)}</td><td>${esc(t.tactic) || na}</td><td>${esc(t.name) || na}</td></tr>`).join('')), String(run.techniques.length)) : ''}
                ${list(run.processes).length ? more('Processes', `<ul class="vtr-names vtr-mono">${run.processes.map(p => `<li>${esc(p)}</li>`).join('')}</ul>`, String(run.processes.length)) : ''}`).join('')}
            ${x.id && !list(x.runs).some(run => list(run.processes).length) ? lazy('crowdstrike_intel', 'sandbox_report', 'Load Full Report', '', { ids: [x.id] }) : ''}`).join('<hr class="ent-line">'),
        links: r => table(['Entity', 'Type', 'Section', 'Risk score'], r.map(x => `<tr><td>${esc(x.name) || na}</td><td>${esc(x.type) || na}</td><td>${esc(x.section) || na}</td><td>${has(x.score) ? esc(x.score) : na}</td></tr>`).join('')),
        history: r => `<div class="ent-chart"><canvas role="img" aria-label="${esc(`Risk score of the last 90 days: ${r.length} values, lowest ${Math.min(...r.map(p => p.score))}, highest ${Math.max(...r.map(p => p.score))}`)}"></canvas></div>${more('Values', table(['Time', 'Risk score'], r.map(p => `<tr><td>${esc(day(p.at))}</td><td>${esc(p.score)}</td></tr>`).join('')), String(r.length))}`,
        behaviour_mitre_trees: r => table(['ID', 'Technique', 'Tactic', 'Sandboxes'], r.map(x => `<tr><td class="vtr-mono">${esc(x.id)}</td><td>${esc(x.title) || na}</td><td>${esc(x.tactic) || na}</td><td>${esc(list(x.sandboxes).join(', '))}</td></tr>`).join(''))
    };
    VIEWS.sandbox_report = VIEWS.sandbox;
    const collections = r => table(['Name', 'Type', 'Source', 'Updated', ''], r.map(x => `<tr><td><strong>${esc(x.title || x.id)}</strong>${list(x.aliases).length ? `<br><small>${esc(x.aliases.slice(0, 6).join(', '))}</small>` : ''}</td><td>${esc(sentence(x.type)) || na}</td><td>${esc(x.origin) || na}</td><td>${esc(day(x.updated || x.published)) || na}</td><td>${external(x.url, 'Open')}</td></tr>`).join(''));

    function draw(canvas, points) {
        if (!window.Chart) return;
        const style = getComputedStyle(document.documentElement), color = style.getPropertyValue('--chart-1').trim() || '#338ced', text = style.getPropertyValue('--text-muted').trim() || '#94a3b8';
        new window.Chart(canvas, { type: 'line', data: { labels: points.map(p => day(p.at)), datasets: [{ data: points.map(p => p.score), borderColor: color, backgroundColor: color, borderWidth: 2, pointRadius: points.length > 40 ? 0 : 2, stepped: true }] },
            options: { responsive: true, maintainAspectRatio: false, animation: false, plugins: { legend: { display: false } }, interaction: { mode: 'index', intersect: false },
                scales: { y: { min: 0, max: 99, title: { display: true, text: 'Risk score', color: text }, ticks: { color: text }, grid: { color: 'rgba(148,163,184,.12)' } }, x: { ticks: { color: text, maxTicksLimit: 6, maxRotation: 0 }, grid: { display: false } } } } });
    }

    async function request(box, button) {
        const run = window.IocSearch.runFor(box.closest('.result-block')), { ent: provider, pivot } = box.dataset;
        if (!run || button.disabled) return;
        const label = button.textContent;
        button.disabled = true;
        button.innerHTML = `${M.icon('progress_activity', 'ms-spin')} ${esc(label)}`;
        let answer;
        try {
            answer = await M.getJson(`/api/enterprise/${provider}/pivot`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ type: run.type, indicator: run.indicator, pivot, ids: JSON.parse(box.dataset.ids || '[]'), id: box.dataset.id || '',
                cursor: button.dataset.cursor || '', vt_key: provider === 'gti' ? localStorage.getItem('ioc_vt_key') || '' : '' }) });
        } catch (error) { answer = { lookup_status: 'error', note: error.message }; }
        if (!box.isConnected) return;
        const next = !!button.dataset.cursor, found = list(answer.items);
        if (answer.lookup_status && answer.lookup_status !== 'no_records') {
            box.querySelector('.is-warn')?.remove();
            button.disabled = false; button.textContent = label;
            button.insertAdjacentHTML('beforebegin', `<p class="vtr-note is-warn">${esc(answer.note)}</p>`);
            return;
        }
        const title = provider === 'gti' && !next ? `<h4 class="ent-title">${esc(label)}</h4>` : '';
        const html = `${title}${found.length ? (VIEWS[pivot] || collections)(found) : note(`${NAMES[provider]} returned no records for this.`)}${answer.cursor ? `<button type="button" class="sigma-btn-secondary hd-small" data-ent-act data-cursor="${esc(answer.cursor)}">Load More</button>` : ''}`;
        if (next) { button.insertAdjacentHTML('beforebegin', html); button.remove(); } else { box.innerHTML = html; box.classList.add('is-loaded'); }
        const canvas = box.querySelector('canvas');
        if (canvas) draw(canvas, found);
        box.tabIndex = -1; box.focus({ preventScroll: true });
    }
    document.addEventListener('click', event => {
        const button = event.target.closest?.('[data-ent-act]');
        if (button) request(button.closest('[data-ent]'), button);
    });

    const sections = (id, data, context) => id === 'crowdstrike_intel' ? crowdstrike(data, context) : recordedFuture(data);
    window.IocEnterprise = { IDS, NAMES, sections, gti };
})();

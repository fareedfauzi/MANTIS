/**
 * AbuseIPDB results of an IP lookup. Reports are claims by AbuseIPDB users, and the score is AbuseIPDB's own.
 * Everything counted here covers one reporting period and only the reports that were retrieved.
 */
(() => {
    const M = window.MantisUtils, esc = M.escapeHtml, icon = M.icon;
    const { rows, more, table, list, plain, has, count } = window.IocVirusTotal.ui;

    // https://www.abuseipdb.com/categories
    const CATEGORIES = ['', 'DNS Compromise', 'DNS Poisoning', 'Fraud Orders', 'DDoS Attack', 'FTP Brute-Force', 'Ping of Death', 'Phishing', 'Fraud VoIP', 'Open Proxy', 'Web Spam', 'Email Spam', 'Blog Spam', 'VPN IP', 'Port Scan', 'Hacking', 'SQL Injection', 'Spoofing', 'Brute-Force', 'Bad Web Bot', 'Exploited Host', 'Web App Attack', 'SSH', 'IoT Targeted'];
    const PERIODS = [30, 60, 90, 180, 365], SIZE = 10, PER_REQUEST = 100, DAY = 864e5;
    const categoryOf = c => { const id = c && typeof c === 'object' ? c.id : c; return CATEGORIES[id] || `Unknown category ${id}`; };
    const time = value => { const t = Date.parse(value || ''); return Number.isFinite(t) ? t : null; };
    const when = value => { const t = typeof value === 'number' ? value : time(value); return t === null ? '' : window.IocThreatFox.utc(new Date(t).toISOString()); };
    const number = (...values) => { const v = values.find(has); return v !== undefined && Number.isFinite(Number(v)) ? Number(v) : null; };
    const flag = (...values) => values.find(v => typeof v === 'boolean') ?? null;
    const yesNo = value => value === null ? 'Not reported' : value ? 'Yes' : 'No';
    const na = '<span class="vtr-na">Not reported</span>';

    /** One report from either request, in one shape. */
    const reportOf = r => ({ at: time(r.reportedAt), categories: [...new Set(list(r.categories).map(categoryOf))], comment: typeof r.comment === 'string' ? r.comment.trim() : '', reporter: r.reporterId ?? '', country: r.reporterCountryName || r.reporterCountryCode || '' });
    const keyOf = r => JSON.stringify([r.at, r.reporter, r.categories, r.comment]);

    /** The check in one shape. The original response is preferred: earlier versions kept 25 reports and turned missing numbers into zero. */
    function checkOf(data) {
        const raw = plain(plain(data).data), n = plain(plain(data).normalized), net = plain(n.network), seen = new Set();
        const first = list(raw.reports).length ? list(raw.reports) : list(n.recent_reports), extra = plain(data.more);
        const reports = [...first, ...list(extra.reports)].filter(r => r && typeof r === 'object').map(reportOf).filter(r => !seen.has(keyOf(r)) && seen.add(keyOf(r))).sort((a, b) => (b.at || 0) - (a.at || 0));
        return { ip: raw.ipAddress || n.ip || '', score: number(raw.abuseConfidenceScore, n.score), total: number(raw.totalReports, n.total_reports), reporters: number(raw.numDistinctUsers, n.distinct_users), last: raw.lastReportedAt || n.last_reported || '',
            period: number(n.max_age_days), whitelist: flag(raw.isWhitelisted, n.whitelist), tor: flag(raw.isTor, n.tor), isPublic: flag(raw.isPublic, n.is_public), version: raw.ipVersion ?? net.ip_version ?? '',
            isp: raw.isp || net.isp || '', usage: raw.usageType || net.usage_type || '', country: raw.countryName || net.country || '', code: raw.countryCode || net.country_code || '', domain: raw.domain || net.domain || '', hostnames: list(raw.hostnames).length ? list(raw.hostnames) : list(n.hostnames),
            quota: plain(data.rate_limit), reports, initial: first.length, pages: list(extra.pages) };
    }

    const views = new WeakMap();
    const viewOf = data => { if (!views.has(data)) views.set(data, { period: 0, page: 1, error: '', busy: '' }); return views.get(data); };
    /** The shown check. Other periods are stored next to the result of the lookup and never replace it. */
    const shownOf = (data, view) => plain(data.periods)[view.period] || data;

    function frequency(reports) {
        const totals = new Map();
        reports.forEach(r => r.categories.forEach(c => totals.set(c, (totals.get(c) || 0) + 1)));
        return [...totals].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    }
    /** Reports per hour, day or week. Time before the oldest retrieved report is left out when reports are missing. */
    function activityOf(c, end) {
        const times = c.reports.map(r => r.at).filter(t => t !== null);
        if (times.length < 3) return null;
        const complete = c.period !== null && c.total !== null && c.reports.length >= c.total, oldest = Math.min(...times), last = Math.max(end || 0, ...times);
        const start = complete ? Math.min(oldest, last - c.period * DAY) : oldest, span = last - start, step = span <= 2 * DAY ? DAY / 24 : span <= 120 * DAY ? DAY : 7 * DAY;
        const base = Math.floor(start / step) * step, bins = Array(Math.floor((last - base) / step) + 1).fill(0);
        times.forEach(t => { bins[Math.floor((t - base) / step)] += 1; });
        const label = t => { const iso = new Date(t).toISOString(); return step < DAY ? `${window.MantisCharts.dateLabel(iso.slice(0, 10))}, ${iso.slice(11, 16)}` : iso.slice(0, 10); };
        return { labels: bins.map((_, i) => label(base + i * step)), values: bins, unit: step < DAY ? 'hour' : step === DAY ? 'day' : 'week', complete, start };
    }

    const scoreBadge = score => score === null ? 'Not reported' : { html: M.badge(score >= 75 ? 'high' : score >= 25 ? 'medium' : 'neutral', `${score}%`, 'Abuse confidence score of AbuseIPDB') };
    const coverage = c => c.total === null ? `${count(c.reports.length, 'report')} retrieved` : `${c.reports.length.toLocaleString()} of ${count(c.total, 'report')} retrieved`;

    function overview(data, c, view, at) {
        const quota = c.quota, options = [...new Set([...PERIODS, ...(c.period ? [c.period] : [])])].sort((a, b) => a - b), selected = view.wanted || c.period;
        const lead = c.total === 0 ? `Nobody reported this address to AbuseIPDB in ${c.period ? `these ${c.period} days` : 'the period of this lookup'}. This does not show that the address is safe.`
            : 'The score is AbuseIPDB\'s own rating of user reports and not a MANTIS verdict. Reports are claims by users and were not verified.';
        return `${rows([['Abuse confidence score', scoreBadge(c.score)], ['Total reports', c.total === null ? 'Not reported' : c.total.toLocaleString()], ['Distinct reporters', c.reporters === null ? 'Not reported' : c.reporters.toLocaleString()],
                ['Last reported', when(c.last) || (c.total === 0 ? 'No report' : 'Not reported')], ['Reporting period', c.period ? `Last ${c.period} days` : 'Not recorded'], ['Collected by MANTIS', when(at)]])}
            <p class="vtr-note">${lead}${c.whitelist ? ' The address is on an AbuseIPDB whitelist, which is no guarantee of safety. AbuseIPDB advises relying on the score.' : ''}</p>
            <div class="vtr-rel-head aip-period"><span class="vtr-muted">Reporting period</span><div class="mantis-tabs pdr-switch" role="group" aria-label="Reporting period">${options.map(d => `<button type="button" data-aip="period" data-days="${d}" aria-pressed="${d === selected}"${view.busy ? ' disabled' : ''}>${d} days</button>`).join('')}</div>${view.busy === 'period' ? `<span class="vtr-muted" role="status">${icon('progress_activity', 'ms-spin')} Loading ${selected} days</span>` : ''}
                <button type="button" class="sigma-btn-secondary hd-small" data-aip="case">${icon('add')} Add to Case</button>
                <a class="sigma-btn-secondary hd-small" href="https://www.abuseipdb.com/check/${encodeURIComponent(c.ip)}" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} Open in AbuseIPDB</a></div>
            ${view.error ? `<p class="vtr-note is-warn" role="alert">${esc(view.error)}</p>` : ''}
            <p class="vtr-note">A period that is not loaded yet uses one check request. ${Object.keys(plain(data.periods)).length ? '' : ''}${has(quota.remaining) && has(quota.limit) ? `AbuseIPDB reported ${Number(quota.remaining).toLocaleString()} of ${Number(quota.limit).toLocaleString()} daily check requests left with this answer${quota.reset ? `, reset ${esc(when(Number(quota.reset) * 1000))}` : ''}.` : ''}</p>`;
    }

    function reportTable(c, view) {
        const pages = Math.max(1, Math.ceil(c.reports.length / SIZE));
        view.page = Math.min(Math.max(1, view.page), pages);
        const row = r => `<tr><td>${esc(when(r.at)) || na}</td><td><div class="vtr-tags">${r.categories.map(x => `<span class="vtr-tag">${esc(x)}</span>`).join('') || na}</div></td><td>${M.country(r.country) || na}${has(r.reporter) ? `<small class="tfx-desc">Reporter ${esc(r.reporter)}</small>` : ''}</td>
            <td>${r.comment ? r.comment.length <= 160 ? `<div class="aip-comment is-short">${esc(r.comment)}</div>` : `<details class="pdr-long"><summary>${esc(r.comment.slice(0, 140))}...</summary><pre class="aip-comment">${esc(r.comment)}</pre></details>` : '<span class="vtr-na">No comment</span>'}</td></tr>`;
        const from = (view.page - 1) * SIZE, missing = c.total !== null && c.reports.length < c.total;
        return `<p class="vtr-note" role="status">${coverage(c)}, newest first. Comments can contain log data. The country is that of the reporter, not of an attacker.</p>
            ${table(['Reported', 'Categories', 'Reporter country', 'Comment'], c.reports.slice(from, from + SIZE).map(row).join(''))}
            ${pages > 1 ? `<div class="sigma-pagination-bar otr-pager" style="display:flex"><span class="sigma-pagination-info">Showing ${from + 1}-${Math.min(from + SIZE, c.reports.length)} of ${c.reports.length.toLocaleString()} retrieved reports</span><div class="sigma-pagination-controls">
                <button type="button" class="sigma-page-btn" data-aip="page" data-page="${view.page - 1}"${view.page <= 1 ? ' disabled' : ''}>${icon('chevron_left')} Prev</button><span class="vtr-note">Page ${view.page} of ${pages}</span><button type="button" class="sigma-page-btn" data-aip="page" data-page="${view.page + 1}"${view.page >= pages ? ' disabled' : ''}>Next ${icon('chevron_right')}</button></div></div>` : ''}
            ${view.moreError ? `<p class="vtr-note is-warn" role="alert">${esc(view.moreError)} The reports above are kept.</p>` : ''}
            ${missing && c.period ? `<button type="button" class="sigma-btn-secondary hd-small" data-aip="more"${view.busy ? ' disabled' : ''}>${icon(view.busy === 'more' ? 'progress_activity' : 'download', view.busy === 'more' ? 'ms-spin' : '')} Load Up to ${PER_REQUEST} More Reports</button><p class="vtr-note">Uses one request of the separate report quota.</p>` : missing ? '<p class="vtr-note">Run the lookup again to load more reports. The period of this saved result is not known.</p>' : ''}`;
    }

    function sections(data, { at }) {
        const view = viewOf(data), shown = shownOf(data, view), c = checkOf(shown), collected = time(shown.collected_at) ?? at;
        if (c.score === null && c.total === null && !c.isp && !c.reports.length) return [];
        const cards = [], part = (title, symbol, html) => cards.push({ title, icon: symbol, html: `<div class="vtr vt-details-grid">${html}</div>` });
        part('Abuse Confidence Overview', 'description', overview(data, c, view, collected));
        const activity = activityOf(c, collected), totals = frequency(c.reports);
        if (activity) part('Report Activity', 'bar_chart', `<div class="aip-chart" data-aip-chart="activity"></div><p class="vtr-note">Reports per ${activity.unit}, UTC. ${coverage(c)}${c.period ? ` for the last ${c.period} days` : ''}. ${activity.complete ? '' : `Older reports exist or the total is unknown, so nothing is shown before ${esc(when(activity.start))}.`}</p>`);
        if (totals.length) part('Abuse Categories', 'category', `${c.reports.length >= 5 ? '<div class="aip-chart" data-aip-chart="categories"></div>' : `<div class="vtr-tags">${totals.map(([name, n]) => `<span class="vtr-tag">${esc(name)}: ${n}</span>`).join('')}</div>`}<p class="vtr-note">Counted from ${count(c.reports.length, 'retrieved report')}${c.total !== null && c.reports.length < c.total ? `, not from all ${c.total.toLocaleString()}` : ''}. A report can have several categories.</p>`);
        if (c.reports.length) part('Recent Abuse Reports', 'list_alt', `<div class="vtr" data-aip-reports>${reportTable(c, view)}</div>`);
        const names = c.hostnames.filter(h => typeof h === 'string' && h.trim());
        part('Network Information', 'public', `${rows([['IP version', has(c.version) ? `IPv${c.version}` : ''], ['Public address', yesNo(c.isPublic)], ['ISP', c.isp || 'Not reported'], ['Usage type', c.usage || 'Not reported'], ['Country', [c.country, c.country && c.code ? `(${c.code})` : c.code].filter(Boolean).join(' ') || 'Not reported'], ['Network domain', c.domain, true],
                ['Tor exit node', yesNo(c.tor)], ['AbuseIPDB whitelist', c.whitelist === null ? 'Not reported' : c.whitelist ? 'Listed' : 'Not listed']])}
            ${names.length ? more('Host names', `<ul class="vtr-names">${names.slice(0, 200).map(h => `<li class="vtr-mono">${esc(h)}</li>`).join('')}</ul>`, String(names.length), names.length <= 5) : ''}
            <p class="vtr-note">Hosting, Tor use or a country alone is not evidence of malicious activity.</p>`);
        if (c.reports.length) setTimeout(watchCharts, 0);
        return cards;
    }

    // ---- Charts are drawn when they become visible: a hidden provider has no width ----
    const observer = new IntersectionObserver(entries => entries.filter(e => e.isIntersecting).forEach(({ target }) => { observer.unobserve(target); draw(target); }));
    const watchCharts = () => document.querySelectorAll('[data-aip-chart]:not([data-watched])').forEach(box => { box.dataset.watched = '1'; observer.observe(box); });
    function draw(box) {
        const run = runFor(box), data = run?.results.abuseipdb;
        if (!data) return;
        const shown = shownOf(data, viewOf(data)), c = checkOf(shown);
        if (box.dataset.aipChart === 'activity') {
            const a = activityOf(c, time(shown.collected_at) ?? run.sources.get('abuseipdb')?.at);
            if (a) window.MantisCharts.bar(box, { labels: a.labels, datasets: [{ label: 'Reports', data: a.values }] });
        } else {
            const totals = frequency(c.reports);
            window.MantisCharts.bar(box, { horizontal: true, labels: totals.map(([name]) => name), datasets: [{ label: 'Reports', data: totals.map(([, n]) => n) }] });
        }
    }

    // ---- Actions ----
    const runFor = node => window.IocSearch.runFor(node.closest('.result-block'));
    const keyValue = () => document.getElementById('abuseipdb-key')?.value.trim() || localStorage.getItem('ioc_abuseipdb_key') || '';
    async function ask(path, body) {
        try {
            const response = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...body, abuseipdb_key: keyValue() }) });
            const answer = await response.json().catch(() => ({}));
            return response.ok || answer.error ? answer : { error: `MANTIS answered with HTTP ${response.status}` };
        } catch { return { error: 'MANTIS could not be reached' }; }
    }
    const save = run => { if (run.historyId) window.saveHistory(run.type, run.indicator, run.results).catch(e => console.error('History save error:', e)); };

    async function showPeriod(button, run, data, view) {
        const days = Number(button.dataset.days), original = checkOf(data).period, block = button.closest('.result-block');
        await openPeriod(days, original, run, data, view);
        // The buttons were drawn again, so the keyboard position is restored.
        if (document.activeElement === document.body) block.querySelector(`[data-aip="period"][data-days="${days}"]`)?.focus({ preventScroll: true });
    }
    async function openPeriod(days, original, run, data, view) {
        Object.assign(view, { error: '', moreError: '', wanted: days });
        if (days !== original && !plain(data.periods)[days]) {
            view.busy = 'period';
            window.IocSearch.redraw(run, 'abuseipdb');
            const answer = await ask('/api/abuseipdb-check', { ip: checkOf(data).ip || run.indicator, max_age: days });
            view.busy = '';
            if (answer.error) {
                Object.assign(view, { error: `The last ${days} days could not be loaded: ${answer.error}.`, wanted: 0 });
                return window.IocSearch.redraw(run, 'abuseipdb');
            }
            data.periods = { ...plain(data.periods), [days]: answer };
            save(run);
        }
        Object.assign(view, { period: days === original ? 0 : days, page: 1, wanted: 0 });
        window.IocSearch.redraw(run, 'abuseipdb');
    }
    async function loadMore(run, data, view) {
        const shown = shownOf(data, view), c = checkOf(shown), page = Math.max(Math.floor(c.initial / PER_REQUEST), ...c.pages) + 1;
        Object.assign(view, { busy: 'more', moreError: '' });
        window.IocSearch.redraw(run, 'abuseipdb');
        const answer = await ask('/api/abuseipdb-reports', { ip: c.ip || run.indicator, max_age: c.period, page, per_page: PER_REQUEST });
        view.busy = '';
        if (answer.error) view.moreError = `More reports could not be loaded: ${answer.error}.`;
        else if (!list(answer.reports).length) view.moreError = 'AbuseIPDB returned no further reports.';
        else {
            const before = plain(shown.more);
            shown.more = { pages: [...list(before.pages), page], reports: [...list(before.reports), ...list(answer.reports)] };
            save(run);
        }
        window.IocSearch.redraw(run, 'abuseipdb');
    }
    function addToCase(run, data, view) {
        const T = window.CaseTools, shown = shownOf(data, view), c = checkOf(shown), at = time(shown.collected_at) ?? run.sources.get('abuseipdb')?.at;
        const snapshot = Object.fromEntries([['Abuse confidence score', c.score === null ? '' : `${c.score}%`], ['Total reports', c.total], ['Distinct reporters', c.reporters], ['Reporting period', c.period ? `Last ${c.period} days` : 'Not recorded'], ['Last reported', c.last],
            ['Categories in retrieved reports', frequency(c.reports).map(([name, n]) => `${name} (${n})`).join(', ')], ['Retrieved reports', c.reports.length ? coverage(c) : ''], ['ISP', c.isp], ['Usage type', c.usage], ['Network domain', c.domain], ['Country', c.country || c.code],
            ['Tor exit node', c.tor === null ? '' : yesNo(c.tor)], ['AbuseIPDB whitelist', c.whitelist === null ? '' : yesNo(c.whitelist)]].filter(([, v]) => has(v)).map(([k, v]) => [k, String(v).slice(0, 1000)]));
        T.addToCase({ open: 'indicators', items: [T.iocItem(run.indicator, 'A new indicator starts with the assessment Unknown. An existing one is linked and keeps its assessment.'),
            T.evidenceItem({ kind: 'intelligence', title: `AbuseIPDB check of ${c.ip || run.indicator}`, source: 'AbuseIPDB', record_id: `abuseipdb:${c.ip || run.indicator}:${c.period || 'unknown'}`, url: `https://www.abuseipdb.com/check/${encodeURIComponent(c.ip || run.indicator)}`, published_at: '', collected_at: at ? new Date(at).toISOString() : undefined, snapshot })] });
    }
    document.addEventListener('click', event => {
        const button = event.target.closest?.('[data-aip]');
        if (!button) return;
        const run = runFor(button), data = run.results.abuseipdb, view = viewOf(data), act = button.dataset.aip;
        if (act === 'period') showPeriod(button, run, data, view);
        if (act === 'more') loadMore(run, data, view);
        if (act === 'case') addToCase(run, data, view);
        if (act === 'page') { view.page = Number(button.dataset.page); button.closest('[data-aip-reports]').innerHTML = reportTable(checkOf(shownOf(data, view)), view); }
    });

    window.IocAbuseIpdb = { sections, checkOf, activityOf, frequency };
})();

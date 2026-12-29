// IOC Search: provider states, the lookup summary, provider navigation and source preferences.
// The lookup itself and the provider renderers are in app.js.
(() => {
    'use strict';

    const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
    const icon = (name, cls = '') => `<span class="material-symbols-outlined${cls ? ` ${cls}` : ''}" aria-hidden="true">${name}</span>`;
    const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

    // group: which navigation filter a state belongs to. Only `failed` states are offered for a retry.
    const STATUS = {
        pending: { label: 'Pending', icon: 'schedule', group: 'running', hint: 'Waiting for its turn' },
        loading: { label: 'Loading', icon: 'progress_activity', group: 'running', hint: 'Waiting for the provider' },
        results: { label: 'Results available', icon: 'check_circle', group: 'results', hint: 'The provider returned records' },
        empty: { label: 'No records', icon: 'remove_circle', group: 'empty', hint: 'The provider answered and has no record of this indicator' },
        key: { label: 'API key required', icon: 'key', group: 'failed', hint: 'Not queried, because no API key is set' },
        rate: { label: 'Rate limited', icon: 'speed', group: 'failed', hint: 'The provider refused the request because of a rate limit or quota' },
        timeout: { label: 'Timeout', icon: 'schedule', group: 'failed', hint: 'The provider did not answer in time' },
        error: { label: 'Provider error', icon: 'error', group: 'failed', hint: 'The request failed' },
        stale: { label: 'Local data out of date', icon: 'schedule', group: 'failed', hint: 'The local copy of this source is too old to answer' },
        nodata: { label: 'No local data', icon: 'error', group: 'failed', hint: 'This source has no local copy yet' },
        older: { label: 'Older matches only', icon: 'history', group: 'empty', hint: 'The provider has matches outside the time window of the plan' },
        window: { label: 'Outside the time window', icon: 'history', group: 'failed', hint: 'The plan does not cover the time of this record' },
        auth: { label: 'API key rejected', icon: 'key', group: 'failed', hint: 'The provider did not accept the API key' },
        scope: { label: 'Access denied', icon: 'lock', group: 'failed', hint: 'The key or the plan does not allow this lookup' },
        tls: { label: 'Certificate not trusted', icon: 'lock_open', group: 'failed', hint: 'The TLS certificate of the instance could not be verified' },
        credits: { label: 'No credits left', icon: 'speed', group: 'failed', hint: 'The credits of the key are used up' },
        init: { label: 'Local data loading', icon: 'hourglass_top', group: 'failed', hint: 'MANTIS still prepares the local data of this source' },
        partial: { label: 'Partly searched', icon: 'checklist', group: 'failed', hint: 'Only a part of the local data could be searched' },
        manual: { label: 'Not searched', icon: 'search', group: 'other', hint: 'This source is searched only when you start it' },
        skipped: { label: 'Not applicable', icon: 'block', group: 'other', hint: 'The provider does not support this kind of lookup' },
        gated: { label: 'Not enabled', icon: 'lock', group: 'other', hint: 'MANTIS does not send requests to this provider yet' },
        withheld: { label: 'Not saved (license)', icon: 'lock', group: 'other', hint: 'The provider license does not allow saving this payload in browser history; search again to retrieve it' },
        cancelled: { label: 'Cancelled', icon: 'cancel', group: 'other', hint: 'Stopped before the provider answered' }
    };
    // Records arrived, but the provider refused or failed one of its operations. The section says which one.
    const PARTIAL = { label: 'Partial results', icon: 'warning', group: 'results', hint: 'One part of the lookup failed. The result says which one' };
    const faceOf = row => row.partial && row.status === 'results' ? PARTIAL : STATUS[row.status];
    const FILTERS = [['all', 'All Sources'], ['results', 'With Results'], ['empty', 'No Records'], ['failed', 'Failed']];

    /** State for the text of a provider error. */
    function classifyMessage(message) {
        const text = String(message || '').replace(/^\s*Lookup error:\s*/i, '').trim();
        if (/^skipped\b|none of the selected sources support|not supported|unsupported/i.test(text)) return 'skipped';
        if (/\b(429|402)\b|rate.?limit|too many requests|quota/i.test(text)) return 'rate';
        if (/time[ds]?[ -]?out|deadline exceeded|\b504\b/i.test(text)) return 'timeout';
        if (/did not accept the API (key|token)/i.test(text)) return 'auth';
        if (/denied access/i.test(text)) return 'scope';
        if (/\bno\b.*\b(api[ -]?)?(key|token)\b|(key|token)\b.*\b(is )?(required|missing|not (configured|set|provided))|not configured/i.test(text)) return 'key';
        if (/^(not found\b|no data\b|no results?\b|(http )?404$|no\b.{0,80}\b(found|match(ed|es)?|records?)\b)/i.test(text)) return 'empty';
        if (/did not accept the API|\b401\b|unauthori[sz]ed|invalid.*(key|token)|(key|token).*(invalid|expired)/i.test(text)) return 'auth';
        if (/\b403\b|denied access|forbidden|access denied|account has no access/i.test(text)) return 'scope';
        return 'error';
    }

    /** A local source without a match. Only complete and current data allows the answer "no records". */
    function localState({ state, updated_at: at }) {
        const day = at ? ` It was last synchronized on ${String(at).slice(0, 10)}.` : '';
        return { stale: { status: 'stale', message: `No match in the local copy, but it is out of date.${day} A newer record can be missing.` },
            empty: { status: 'nodata', message: 'This source has no local data yet, so nothing was searched. Synchronize or collect it on its own page.' },
            initializing: { status: 'init', message: 'MANTIS still prepares the local data of this source. Try again in a moment.' },
            partial: { status: 'partial', message: 'No match in the part of the local data that is ready. A record can be missing.' },
            unavailable: { status: 'error', message: 'The local data of this source could not be read.' },
            disabled: { status: 'skipped', message: 'This source is switched off in Data Feeds.' } }[state] || { status: 'empty', message: '' };
    }

    /** State of one provider response, or null when only its rendered content can tell. */
    function classifyResponse(data) {
        if (data === null || data === undefined) return { status: 'empty', message: '' };
        if (typeof data !== 'object' || Array.isArray(data)) return null;
        // Historical payloads stripped at save time by provider license are withheld, never provider errors.
        if (data.not_saved || data.lookup_status === 'withheld' || data.payload_availability === 'withheld') {
            return { status: 'withheld', message: String(data.note || 'The license of this provider does not allow saving its records in the history. Search again to see them.'), withheld: true };
        }
        // Local sources say themselves what happened, because they also describe their coverage.
        if (typeof data.outcome === 'string' && Object.hasOwn(STATUS, data.outcome)) return { status: data.outcome, message: String(data.note || data.error || '') };
        if (data.dataset && !data.error && !['matches', 'data', 'results', 'articles', 'posts'].some(k => data[k]?.length)) return localState(data.dataset);
        const own = { no_records: 'empty', unavailable: 'error', not_applicable: 'skipped', auth_error: 'auth', permission_denied: 'scope', capability_unavailable: 'scope', rate_limited: 'rate', timeout: 'timeout', not_configured: 'key', not_enabled: 'gated', unexpected: 'error', unsupported: 'skipped' }[data.lookup_status];
        // Statuses of abuse.ch services, also in answers that were saved before the backend read them.
        if (/^no_results?$|_not_found$/.test(data.query_status || '')) return { status: 'empty', message: '' };
        // OpenPhish also says how current its local copy is.
        if (own === 'error' && data.feed) return { status: data.feed.last_success ? 'stale' : 'nodata', message: String(data.note || '') };
        if (own) return { status: own, message: String(data.note || ''), coverage: !!data.coverage };
        if (Array.isArray(data.matches) && !data.matches.length && data.note && Object.keys(data).length === 2) return { status: 'empty', message: '' };
        if (data.missing_key) return { status: 'key', message: String(data.error || '') };
        if (!data.error) return null;
        // Some providers report a problem with one part next to the records they did return.
        const filled = value => Array.isArray(value) ? value.length > 0 : !!value && typeof value === 'object' && Object.values(value).some(v => typeof v === 'object' ? filled(v) : false);
        if (Object.entries(data).some(([name, value]) => !['error', 'errors', 'feed', 'coverage', 'local_rules'].includes(name) && filled(value))) return null;
        const raw = typeof data.error === 'string' ? data.error : data.error === true ? 'The provider reported an error without details' : data.error.message || data.error.detail || JSON.stringify(data.error);
        return { status: classifyMessage(raw), message: String(raw) };
    }

    /** What happened, for the analyst. The original text stays under Technical Details. */
    function explain(status, message, label) {
        const text = String(message || '');
        // These messages already name the cause and hold no internal detail.
        if (/^(Shodan|FOFA|ZoomEye|Netlas|LeakIX|Silent Push|Validin|Censys|DNSDumpster|Driftnet|Etugen|URLScan(?:\.io)?|URLhaus|PhishStats|OpenPhish|ORKL CTI|ThreatCluster|MISP|ThreatActorUsernames|NetAPI|crt\.sh|RIPEstat|RansomLook|Ransomware\.live(?: PRO)?|TwitterAPI\.io|TweetFeed|Internet Archive|Common Crawl) (?!request failed|request timed out|sent an)/.test(text) && (status !== 'empty' || /^(OpenPhish|ORKL CTI) (has|returned) no /.test(text))) return text;
        if (status !== 'empty' && /^(CrowdStrike Falcon Intelligence|Recorded Future|Google Threat Intelligence) (did|is|needs)|^The (account does not have the permission|subscription does not include|request limit of|request to (CrowdStrike|Recorded|Google))|^Requests to (CrowdStrike|Recorded|Google).* are turned off|^The license of this provider/.test(text)) return text;
        if (/^No matching (clusters|attributes|username records)\b|^(RansomLook has no|Ransomware\.live (has|lists) no|TwitterAPI\.io returned no|TweetFeed has no|Not listed by NetAPI|NetAPI has no domain|No certificates were found|RIPEstat has no)\b/.test(text)) return text;
        if (/^(No match in the|This source (has no local|is switched)|MANTIS still prepares|The local data of)/.test(text)) return text;
        if (status === 'empty') return `${label} has no record of this indicator. This does not show that the indicator is benign.`;
        if (status === 'key') return `${label} was not queried, because no API key is set.`;
        if (status === 'rate') return `${label} refused the request because of a rate limit or quota. Try again later.`;
        if (status === 'timeout') return `${label} did not answer in time. Its records are unknown.`;
        if (status === 'manual') return `${label} is searched only when you start it.`;
        if (status === 'skipped') return `${label} does not support this kind of lookup.`;
        if (status === 'cancelled') return `The lookup was cancelled before ${label} answered.`;
        if (/answered in a form that MANTIS does not know|not bound to the API key|has local data for this type|^GitHub (could not search|did not accept|denied access)/i.test(text)) return text;
        if (/account has no access|account or API key is not active/i.test(text)) return `${label} denied access. Check the account and its plan.`;
        if (/\b401\b|unauthori[sz]ed|invalid.*(key|token)|(key|token).*(invalid|expired)/i.test(text)) return `${label} did not accept the API key.`;
        if (/\b403\b|forbidden|access denied/i.test(text)) return `${label} denied access. The API key or its plan may not cover this lookup.`;
        if (/connection|resolve|unreachable|failed to fetch|\b50[023]\b/i.test(text)) return `${label} could not be reached.`;
        return `The request to ${label} failed. Its records are unknown.`;
    }

    // ---- Source preferences ----
    // Only what the analyst switched off is stored, so new providers are selected by default.
    const OFF_KEY = 'mantis_ioc_sources_off';
    const sourcesOff = () => { try { const v = JSON.parse(localStorage.getItem(OFF_KEY)); return new Set(Array.isArray(v) ? v : []); } catch { return new Set(); } };
    function setSources(ids, on) {
        const off = sourcesOff();
        ids.forEach(id => on ? off.delete(id) : off.add(id));
        try { localStorage.setItem(OFF_KEY, JSON.stringify([...off])); } catch { /* the choice still applies to this page */ }
    }

    // ---- Lookups ----
    /** 25 Dec 2026, 21:41 */
    const dateTime = value => {
        const d = new Date(value);
        if (!value || Number.isNaN(d.getTime())) return 'Unknown';
        const two = n => String(n).padStart(2, '0');
        return `${two(d.getDate())} ${['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][d.getMonth()]} ${d.getFullYear()}, ${two(d.getHours())}:${two(d.getMinutes())}`;
    };
    const byResults = new WeakMap(), byWrapper = new WeakMap();
    function createRun(run) {
        return { sources: new Map(), state: 'running', controller: new AbortController(), startedAt: Date.now(), selected: null, eligible: null, ...run };
    }
    function attach(run, wrapper) { byResults.set(run.results, run); byWrapper.set(wrapper, run); }
    function setStatus(run, id, status, message = '', more = {}) {
        run.sources.set(id, { ...run.sources.get(id), id, status, message, ...more });
    }
    function counts(run) {
        const out = { total: run.sources.size, results: 0, empty: 0, failed: 0, running: 0, other: 0, key: 0, cached: 0, cancelled: 0, skipped: 0 };
        for (const s of run.sources.values()) {
            out[STATUS[s.status].group] += 1;
            if (s.status in out && !['results', 'empty'].includes(s.status)) out[s.status] += 1;
            if (s.cached) out.cached += 1;
        }
        out.done = out.total - out.running;
        out.answered = out.results + out.empty;
        out.queried = out.total - out.key - out.skipped - [...run.sources.values()].filter(s => s.status === 'pending' || (s.status === 'cancelled' && !s.sent)).length;
        return out;
    }
    const lastCollected = run => Math.max(0, ...[...run.sources.values()].filter(s => ['results', 'empty'].includes(s.status)).map(s => s.at || 0));
    /** The part of a lookup that is saved with its results. */
    function metaFor(results) {
        const run = results && byResults.get(results);
        if (!run) return null;
        return {
            started_at: run.startedAt ?? null, collected_at: lastCollected(run) || null, state: run.state, selected: run.selected, eligible: run.eligible,
            sources: Object.fromEntries([...run.sources.values()].map(s => [s.id, { label: s.label, status: s.status, message: s.message || '', at: s.at || null, ms: s.ms ?? null, sent: !!s.sent, ...(s.payload_withheld ? { payload_withheld: true, original_status: s.original_status || s.status } : {}) }]))
        };
    }
    /** Statistics of a saved lookup, or null when none were recorded. The status says how the lookup ended, not what its sources answered. */
    function summarize(meta) {
        if (!meta?.sources || !Object.keys(meta.sources).length) return null;
        const sources = new Map(Object.entries(meta.sources)), n = counts({ sources });
        const names = [...sources.values()].filter(s => !['key', 'skipped', 'pending'].includes(s.status) && (s.status !== 'cancelled' || s.sent)).map(s => s.label);
        return { status: { running: 'running', complete: 'done', error: 'error', cancelled: 'cancelled' }[meta.state] || 'unknown',
            answered: n.answered, queried: n.queried, failed: n.failed, results: n.results, selected: meta.selected ?? null, eligible: meta.eligible ?? null, names };
    }

    // ---- Provider identity ----
    const LOGOS = {
        virustotal: 'virustotal.svg', malwarebazaar: 'malwarebazaar.svg', alienvault: 'otx.png', triage: 'triage.png', 'hybrid-analysis': 'hybridanalysis.png',
        tip: 'kaspersky.svg', dnsdumpster: 'dnsdumpster.png', urlscan: 'urlscan.png', threatbook: 'threatbook.png', orkl: 'orkl.png', shodan: 'shodan.png',
        censys: 'censys.png', silentpush: 'silentpush.png', driftnet: 'driftnet.png', netlas: 'netlas.png', zoomeye: 'zoomeye.png', pulsedive: 'pulsedive.png',
        etugen: 'etugen.png', archive: 'internetarchive.svg', abuseipdb: 'abuseipdb.png', threatcluster: 'threatcluster.png', ransomlook: 'ransomlook.png',
        rwlive: 'ransomwarelive.png', misp: 'misp.png', misp_galaxy: 'misp.png', x_monitor: 'x.svg', twitter: 'x.svg', github: 'github.svg',
        github_repos: 'github.svg', malware_news: 'malwarenews.png', greynoise: 'greynoise.png', ripe: 'ripestat.png', phishstats: 'phishstats.png',
        commoncrawl: 'commoncrawl.png', sans: 'sansisc.png', netapi: 'netapi.png'
    };
    const DARK_LOGOS = new Set(['x.svg', 'github.svg']);
    const providerIcon = (id, fallback = 'public') => LOGOS[id]
        ? `<span class="ioc-provider-logo${DARK_LOGOS.has(LOGOS[id]) ? ' is-dark' : ''}"><img src="assets/provider-logos/${LOGOS[id]}" alt="" loading="lazy"></span>`
        : `<span class="ioc-provider-logo">${icon(fallback)}</span>`;

    // ---- Lookup summary ----
    const TYPE_LABELS = { ip: 'IP address', domain: 'Domain', url: 'URL', hash: 'Hash', keyword: 'Keyword', infra: 'Infrastructure' };
    const typeLabel = (type, algorithm) => algorithm ? `Hash, ${String(algorithm).toUpperCase().replace(/^SHA(\d)/, 'SHA-$1')}` : TYPE_LABELS[type] || type || 'Lookup';
    const action = (act, name, label, cls = 'sigma-btn-secondary') => `<button type="button" class="${cls} hd-small" data-ioc-act="${act}">${icon(name)} <span>${label}</span></button>`;
    const isIoc = type => ['ip', 'domain', 'url', 'hash'].includes(type);

    function summaryShell(type) {
        return `<div class="ioc-summary-top">
                <div class="result-entry-title-wrap"><span class="result-entry-type"></span><span class="result-entry-title"></span></div>
                <div class="ioc-result-header-actions">
                    ${isIoc(type) ? action('case', 'add', 'Add to Case') : ''}
                    ${action('save', 'download', 'Save Results')}
                    ${action('copy', 'content_copy', 'Copy Indicator')}
                </div>
            </div>
            <div class="ioc-summary-state"><span class="result-entry-status" role="status"></span><div class="ioc-summary-counts"></div><div class="ioc-summary-run"></div></div>
            <div class="ioc-progress" role="progressbar" aria-label="Sources completed" aria-valuemin="0" hidden><span></span></div>`;
    }
    function updateSummary(wrapper) {
        const header = wrapper.querySelector(':scope > .result-entry-header'), run = byWrapper.get(wrapper);
        if (!header || !run) return;
        const n = counts(run), running = run.state === 'running', at = lastCollected(run), valid = n.answered > 0;
        const status = header.querySelector('.result-entry-status');
        const [key, label] = running ? ['running', `${n.done} of ${n.total} sources completed`]
            : run.restoredAt ? ['cached', `Saved lookup from ${dateTime(run.restoredAt)}`]
                : run.state === 'cancelled' ? ['cancelled', 'Lookup cancelled'] : run.state === 'error' ? ['failed', 'Lookup stopped by an error']
                    : !n.answered ? ['failed', 'No source answered'] : n.failed ? ['partial', 'Completed with failures'] : ['done', 'Completed'];
        status.dataset.state = key;
        status.innerHTML = `${icon({ running: 'progress_activity', cached: 'history', cancelled: 'cancel', failed: 'error', partial: 'warning', done: 'check_circle' }[key], key === 'running' ? 'ms-spin' : '')} ${esc(label)}`;
        const items = [];
        const add = (value, text, tone = '', title = '') => items.push(`<span${tone ? ` data-tone="${tone}"` : ''}${title ? ` title="${esc(title)}"` : ''}><strong>${value}</strong> ${text}</span>`);
        if (run.selected !== null) add(run.selected, 'selected', '', 'Sources that are switched on and have access');
        if (run.eligible !== null) add(run.eligible, 'eligible', '', `Selected sources that support ${typeLabel(run.type)} lookups`);
        const recorded = !run.legacy; // older history entries do not say which sources were asked
        if (recorded) add(n.queried, 'queried', '', 'Sources that received a request');
        else items.push('<span>Collection details were not recorded</span>');
        // While sources are still open, a zero would read as a result.
        if (n.results || !running) add(n.results, 'with results', n.results ? 'results' : '');
        if (n.empty || !running) add(n.empty, 'no records', '', 'The source answered and has no record. This does not show that the indicator is benign.');
        if (n.running) add(n.running, 'pending');
        if (n.failed) add(n.failed, 'failed', 'failed', n.key ? `${n.key} of them need an API key` : 'The records of these sources are unknown');
        if (n.skipped) add(n.skipped, 'not applicable');
        if (n.cancelled) add(n.cancelled, 'cancelled');
        if (n.cached) add(n.cached, 'cached');
        header.querySelector('.ioc-summary-counts').innerHTML = items.join('') + (at ? `<span class="ioc-summary-time">Last collected ${esc(dateTime(at))}</span>` : '');
        const retry = [...run.sources.values()].filter(s => !RETIRED.has(s.id) && (STATUS[s.status].group === 'failed' || s.status === 'cancelled')).length, runBox = header.querySelector('.ioc-summary-run');
        const wanted = running ? 'cancel' : `${retry ? `retry${n.cancelled ? '-open' : ''}` : ''}${run.restoredAt ? ' saved' : ''}`;
        if (runBox.dataset.shown !== wanted) {  // keeps keyboard focus while the counters change
            runBox.dataset.shown = wanted;
            runBox.innerHTML = running ? action('cancel', 'close', 'Cancel Lookup') : (run.restoredAt ? action('history', 'arrow_back', 'Lookup History') : '') + (!retry ? '' : action('retry', 'refresh', n.cancelled ? 'Retry Unfinished Sources' : 'Retry Failed Sources'));
        }
        const bar = header.querySelector('.ioc-progress');
        bar.hidden = !running;
        bar.setAttribute('aria-valuemax', n.total); bar.setAttribute('aria-valuenow', n.done);
        bar.firstElementChild.style.width = `${n.total ? n.done / n.total * 100 : 0}%`;
        for (const act of ['case', 'save']) {
            const target = header.querySelector(`[data-ioc-act="${act}"]`);
            if (target) { target.disabled = !valid; target.title = valid ? '' : 'Available when a source has answered'; }
        }
    }

    // ---- Provider navigation ----
    function navShell(nav) {
        if (nav.querySelector('.ioc-nav-list')) return;
        nav.innerHTML = `<div class="ioc-nav-tools">
                <label class="ioc-nav-search">${icon('search')}<input type="search" placeholder="Find a provider" aria-label="Find a provider"></label>
                <div class="ioc-nav-filters" role="group" aria-label="Filter providers by state">${FILTERS.map(([key, label]) => `<button type="button" data-ioc-filter="${key}" aria-pressed="${key === 'all'}">${label} <span></span></button>`).join('')}</div>
            </div>
            <div class="ioc-nav-list"></div>
            <p class="ioc-nav-none" hidden>No provider matches.</p>`;
    }
    /** rows: [{ name, label, id, icon, status, detail }], in their fixed order. */
    function updateNav(nav, index, rows) {
        navShell(nav);
        const list = nav.querySelector('.ioc-nav-list'), have = new Map([...list.children].map(row => [row.dataset.source, row]));
        rows.forEach((row, position) => {
            let button = have.get(row.name);
            have.delete(row.name);
            if (!button) {
                button = document.createElement('button');
                button.type = 'button';
                button.className = 'result-source-tab';
                Object.assign(button.dataset, { source: row.name, resultIndex: String(index), scope: 'inline' });
                button.setAttribute('aria-pressed', 'false');
            }
            const state = faceOf(row), mark = `${state.label}|${row.detail || ''}`;
            if (button.dataset.mark !== mark) {
                Object.assign(button.dataset, { mark, status: state === PARTIAL ? 'partial' : row.status, group: state.group });
                button.title = `${row.label}: ${state.label}. ${row.detail || state.hint}`;
                button.innerHTML = `${providerIcon(row.id, row.icon)}<span class="ioc-nav-text"><span class="result-source-label">${esc(row.label)}</span><span class="ioc-nav-state">${esc(state.label)}</span></span>${icon(state.icon, `ioc-nav-icon${row.status === 'loading' ? ' ms-spin' : ''}`)}`;
            }
            if (list.children[position] !== button) list.insertBefore(button, list.children[position] || null);
        });
        have.forEach(button => button.remove());
        filterNav(nav);
    }
    function filterNav(nav) {
        const wanted = nav.dataset.filter || 'all', query = nav.querySelector('input').value.trim().toLowerCase();
        const rows = [...nav.querySelectorAll('.result-source-tab')];
        nav.querySelectorAll('[data-ioc-filter]').forEach(button => {
            const key = button.dataset.iocFilter;
            button.setAttribute('aria-pressed', String(key === wanted));
            button.lastElementChild.textContent = rows.filter(r => key === 'all' || r.dataset.group === key).length;
        });
        let shown = 0;
        rows.forEach(row => {
            row.hidden = !((wanted === 'all' || row.dataset.group === wanted) && row.querySelector('.result-source-label').textContent.toLowerCase().includes(query));
            if (!row.hidden) shown += 1;
        });
        nav.querySelector('.ioc-nav-none').hidden = shown > 0;
    }

    /** Sources that MANTIS no longer asks. Saved lookups can still hold their results. */
    const RETIRED = new Set(['cb', 'threatminer', 'twitter']);
    /** Heading above the cards of the selected provider. */
    function providerHead(row, source) {
        const state = faceOf(row), retry = source && !RETIRED.has(row.id) && (state.group === 'failed' || row.status === 'cancelled');
        const facts = [source?.at && ['results', 'empty'].includes(row.status) ? `Collected ${dateTime(source.at)}` : '',
            source?.ms && ['results', 'empty'].includes(row.status) ? `${(source.ms / 1000).toFixed(1)} s` : '', source?.cached ? 'Cached by MANTIS' : ''].filter(Boolean);
        return `${providerIcon(row.id, row.icon)}<div class="ioc-provider-title"><h3>${esc(row.label)}</h3>${facts.length ? `<span>${esc(facts.join(', '))}</span>` : ''}</div>
            <span class="ioc-state-pill" data-status="${state === PARTIAL ? 'partial' : row.status}"${state === PARTIAL ? ` title="${esc(state.hint)}"` : ''}>${icon(state.icon, row.status === 'loading' ? 'ms-spin' : '')} ${esc(state.label)}</span>
            ${row.status === 'key' ? action('keys', 'key', 'Manage API Keys') : ''}${retry ? action('retry-one', 'refresh', 'Retry') : ''}`;
    }
    /** Card body for a source without records to show. */
    function stateBody(status, message, label) {
        if (status === 'pending' || status === 'loading') return `<div class="ioc-state-body" role="status">${icon(STATUS[status].icon, status === 'loading' ? 'ms-spin' : '')}<p>${status === 'loading' ? `Waiting for ${esc(label)}...` : `${esc(label)} is queued.`}</p></div>`;
        const plain = explain(status, message, label), detail = String(message || '').trim();
        const technical = detail && !['empty', 'cancelled', 'key'].includes(status) ? `<details><summary>Technical Details</summary><pre>${esc(detail.slice(0, 1000))}</pre></details>` : '';
        return `<div class="ioc-state-body" data-status="${status}">${icon(STATUS[status].icon)}<div><p>${esc(plain)}</p>${technical}</div></div>`;
    }

    document.addEventListener('click', event => {
        const filter = event.target.closest?.('[data-ioc-filter]');
        if (!filter) return;
        const nav = filter.closest('.result-source-tabs');
        nav.dataset.filter = filter.dataset.iocFilter;
        filterNav(nav);
    });
    document.addEventListener('input', event => { if (event.target.closest?.('.ioc-nav-search')) filterNav(event.target.closest('.result-source-tabs')); });

    window.IocSearch = {
        RETIRED,
        STATUS, classifyMessage, classifyResponse, explain, sourcesOff, setSources, createRun, attach, setStatus, counts, metaFor, typeLabel, plural,
        runFor: wrapper => byWrapper.get(wrapper), runOf: results => byResults.get(results), summarize, dateTime, summaryShell, updateSummary, updateNav, providerHead, stateBody
    };
})();

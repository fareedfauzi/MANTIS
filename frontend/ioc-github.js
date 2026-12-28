/**
 * GitHub search results of an IOC lookup: compact rows with filters over the loaded results.
 * GitHub is contacted only by Load More, Check Repositories and the actions in the details of a row.
 */
(() => {
    const M = window.MantisUtils, esc = M.escapeHtml, icon = M.icon;
    const { list, plain, has, count } = window.IocVirusTotal.ui;
    const LIMIT = 1000, SIZES = [20, 50, 100], NO_CONTEXT = 'Not classified';
    const text = value => typeof value === 'string' ? value.trim() : '';
    const number = value => Number.isFinite(Number(value)) && has(value) ? Number(value).toLocaleString() : '';

    /** One form for all items, also for those saved before the backend normalized them. */
    function itemOf(raw) {
        const repo = plain(raw.repository), isRepo = raw.type === 'repository' || (!!raw.full_name && !raw.path);
        const owner = text(raw.owner) || text(plain(raw.owner).login) || text(plain(repo.owner).login);
        const repository = text(raw.repository) || (isRepo ? text(raw.full_name) || text(raw.name) : text(repo.full_name) || text(repo.name));
        const path = isRepo ? '' : text(raw.path) || text(raw.title) || text(raw.name);
        return {
            isRepo, repository, owner, path, name: isRepo ? repository : text(raw.name) || path.split('/').pop(), key: `${repository}|${path}`.toLowerCase(),
            url: M.safeUrl(raw.html_url) || M.safeUrl(raw.url) || '', repositoryUrl: isRepo ? '' : M.safeUrl(raw.repository_url) || M.safeUrl(repo.html_url) || '',
            description: text(isRepo ? raw.description : raw.repository_description || repo.description), context: text(raw.context), sha: text(raw.short_sha) || text(raw.sha).slice(0, 12),
            snippets: (list(raw.snippets).length ? list(raw.snippets) : list(raw.text_matches).map(m => m?.fragment)).map(text).filter(Boolean),
            terms: list(raw.match_terms).map(text).filter(t => t.length > 1), exact: Array.isArray(raw.exact_in) ? raw.exact_in : null, private: raw.private === true,
            language: text(raw.language), stars: raw.stars ?? raw.stargazers_count, forks: raw.forks ?? raw.forks_count, issues: raw.open_issues ?? raw.open_issues_count, branch: text(raw.default_branch),
            updated: text(raw.updated_at).slice(0, 10), archived: !!raw.archived, fork: !!raw.fork, topics: list(raw.topics).map(text).filter(Boolean), iocs: plain(raw.iocs)
        };
    }
    const cache = new WeakMap();
    function itemsOf(data) {
        const raw = Array.isArray(data.items) ? data.items : list(data.data);
        if (cache.get(data)?.size !== raw.length) {
            const seen = new Map();
            raw.filter(r => r && typeof r === 'object').map(itemOf).forEach(i => { if (!seen.has(i.key)) seen.set(i.key, i); });
            cache.set(data, { size: raw.length, items: [...seen.values()] });
        }
        return cache.get(data).items;
    }

    const views = new WeakMap();
    const viewOf = data => { if (!views.has(data)) views.set(data, { q: '', context: '', match: '', size: SIZES[0], message: '' }); return views.get(data); };
    /** Loaded results that match the filters, in the order of GitHub. A word with a minus sign must not occur. */
    function selected(data) {
        const v = viewOf(data), words = v.q.toLowerCase().split(/\s+/).filter(w => w && w !== '-');
        return itemsOf(data).filter(i => {
            if (v.context && (i.context || NO_CONTEXT) !== v.context) return false;
            if (v.match === 'exact' && !i.exact?.length) return false;
            const all = [i.path, i.repository, i.description, i.context, i.language, ...i.topics, ...i.snippets].join('\n').toLowerCase();
            return words.every(w => w[0] === '-' ? !all.includes(w.slice(1)) : all.includes(w));
        });
    }

    function marked(value, terms) {
        if (!terms.length) return esc(value);
        const pattern = new RegExp(`(${terms.map(t => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`, 'gi');
        return value.split(pattern).map((part, i) => i % 2 ? `<mark>${esc(part)}</mark>` : esc(part)).join('');
    }
    const link = (url, label, cls = 'tgm-link') => url ? `<a class="${cls}" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${label}</a>` : label;

    // ---- Rate limit ----
    /** What GitHub said about the limit, at the time of that request. */
    function rateHtml(rate) {
        const r = plain(rate), reset = Number(r.reset) ? new Date(Number(r.reset) * 1000) : null, facts = [];
        if (has(r.remaining)) facts.push(`${esc(String(r.remaining))}${has(r.limit) ? ` of ${esc(String(r.limit))}` : ''} requests left${r.resource ? ` for ${esc(String(r.resource).replace(/_/g, ' '))}` : ''}`);
        if (reset && !Number.isNaN(reset.getTime())) facts.push(`resets ${esc(reset.toISOString().slice(0, 19).replace('T', ' '))} UTC`);
        if (has(r.retry_after)) facts.push(`GitHub asks to wait ${esc(String(r.retry_after))} seconds`);
        return facts.length ? `<p class="vtr-note">GitHub limit at the time of the request: ${facts.join(', ')}.</p>` : '';
    }

    // ---- Rows ----
    const REFERENCES = [['domains', 'domain', 'Domains'], ['ips', 'ip', 'IP addresses'], ['urls', 'url', 'URLs'], ['hashes', 'hash', 'Hashes'], ['cves', 'cve', 'CVEs'], ['emails', '', 'Email addresses']];
    function referencesHtml(iocs) {
        const groups = REFERENCES.map(([key, type, label]) => [label, type, list(iocs[key]).map(String)]).filter(([, , values]) => values.length);
        if (!groups.length) return '';
        const item = (value, type) => type === 'cve' ? `<a href="#" class="pivot-keyword-link" data-kw="${esc(value)}" data-kwtype="cve">${esc(value)}</a>` : type ? `<a href="#" class="pivot-link" data-type="${type}" data-indicator="${esc(value)}">${esc(value)}</a>` : esc(value);
        return `<div class="ghx-refs"><h5>Text references</h5><p class="vtr-note">Values found in the excerpt by pattern. They are not verified and often harmless, such as documentation links.</p>
            ${groups.map(([label, type, values]) => `<p><span class="hd-muted">${label}</span> ${values.slice(0, 12).map(v => item(v, type)).join(', ')}${values.length > 12 ? ` and ${values.length - 12} more` : ''}</p>`).join('')}</div>`;
    }
    let ids = 0;
    function actionsHtml(i) {
        const base = `ghx-${++ids}`, all = i.repository ? [['repo', 'Repository Details', { repo: i.repository }, 5], ['commits', i.path ? 'Commits of this file' : 'Commits', { repo: i.repository, path: i.path }, 1],
            ['readme', 'README', { repo: i.repository }, 1], ['issues', 'Issues', { repo: i.repository }, 1]] : [];
        if (i.owner) all.push(['user', 'View Owner', { username: i.owner }, 1]);
        if (!all.length) return '';
        return `<div class="ghx-actions">${all.map(([kind, label, data, cost]) => `<button type="button" class="github-load sigma-btn-secondary hd-small" data-kind="${kind}" data-target="${base}-${kind}"${Object.entries(data).map(([k, v]) => ` data-${k}="${esc(v)}"`).join('')} title="${count(cost, 'GitHub request')}">${label}</button>`).join('')}</div>
            <p class="vtr-note">Repository Details sends five requests to GitHub, every other action one.</p>${all.map(([kind]) => `<div id="${base}-${kind}"></div>`).join('')}`;
    }
    function matchBadge(i) {
        if (!i.exact) return '';
        return i.exact.length ? `<span class="ghx-exact">Exact text in ${esc(i.exact.join(' and '))}</span>` : '<span title="GitHub matched the words separately or in a part it did not return">General match</span>';
    }
    function rowHtml(i) {
        const facts = [i.isRepo ? '' : `${icon('folder')} ${link(i.repositoryUrl, esc(i.repository || 'Unknown repository'))}`, i.context && `<span class="ghx-context">${esc(i.context)}</span>`, matchBadge(i),
            i.private && M.badge('medium', 'Private repository'), i.language && esc(i.language), number(i.stars) && `${number(i.stars)} stars`, number(i.forks) && `${number(i.forks)} forks`, i.updated && `Updated ${esc(i.updated)}`,
            i.archived && 'Archived', i.fork && 'Fork', i.sha && `<code title="Git identifier of the file, not a hash of its content">${esc(i.sha)}</code>`].filter(Boolean);
        const rest = i.snippets.slice(1, 6), extra = [number(i.issues) && `${number(i.issues)} open issues`, i.branch && `Default branch ${esc(i.branch)}`].filter(Boolean);
        return `<li class="ghx-row"><h4>${link(i.url, `${esc(i.name || 'GitHub result')} ${i.url ? icon('open_in_new') : ''}`, '')}</h4>
            ${i.path && i.path !== i.name ? `<div class="ghx-path">${esc(i.path)}</div>` : ''}
            <div class="mnw-meta">${facts.map(f => `<span>${f}</span>`).join('')}</div>
            ${i.description ? `<p class="ghx-desc">${esc(i.description)}</p>` : ''}
            ${i.snippets.length ? `<pre class="ghx-code">${marked(i.snippets[0], i.terms)}</pre>` : i.isRepo ? '' : '<p class="vtr-note">GitHub returned no excerpt for this file.</p>'}
            <details class="ghx-more"><summary>Details and actions</summary><div>
                ${extra.length ? `<p class="vtr-note">${extra.join(', ')}</p>` : ''}${i.topics.length ? `<div class="vtr-tags">${i.topics.slice(0, 15).map(t => `<span class="vtr-tag">${esc(t)}</span>`).join('')}</div>` : ''}
                ${rest.map(s => `<pre class="ghx-code is-full">${marked(s, i.terms)}</pre>`).join('')}${referencesHtml(i.iocs)}${actionsHtml(i)}</div></details></li>`;
    }

    // ---- List ----
    const fetchedOf = data => Number(data.fetched) || (Number(data.page) || 1) * (Number(data.per_page) || itemsOf(data).length);
    function listHtml(data) {
        const v = viewOf(data), all = itemsOf(data).length, found = selected(data);
        return `<p class="vtr-note" role="status">${v.q.trim() || v.context || v.match ? `${found.length} of ${count(all, 'loaded result')} match` : `${count(all, 'result')} loaded`}</p>
            ${found.length ? `<ol class="mnw-list">${found.map(rowHtml).join('')}</ol>` : '<div class="mnw-none"><p class="vtr-note">No loaded result matches these filters.</p><button type="button" class="sigma-btn-secondary hd-small" data-ghx="reset">Reset filters</button></div>'}`;
    }
    function moreHtml(data) {
        const v = viewOf(data), total = Number(data.total_count), reachable = Math.min(total || 0, LIMIT), fetched = fetchedOf(data);
        const totals = Number.isFinite(total) && has(data.total_count) ? `GitHub reports ${count(total, 'result')} in total.${total > LIMIT ? ' It gives access to the first 1,000.' : ''}` : '';
        return `${totals ? `<p class="vtr-note">${totals}</p>` : ''}${data.incomplete_results ? '<p class="vtr-note is-warn">GitHub ran out of time, so the search can be incomplete.</p>' : ''}
            ${fetched < reachable ? `<div class="ghx-load"><button type="button" class="sigma-btn-secondary" data-ghx="more">Load More</button><label class="ri-size">Results per request <select class="sigma-filter-select" data-ghx="size">${SIZES.map(n => `<option${n === v.size ? ' selected' : ''}>${n}</option>`).join('')}</select></label><span class="vtr-note">One GitHub request</span></div>` : ''}
            ${v.message ? `<p class="vtr-note is-warn" role="alert">${esc(v.message)}</p>` : ''}${rateHtml(data.rate_limit)}`;
    }

    /** The result card. `source` is the key of the lookup result: github or github_repos. */
    function html(data, source) {
        const items = itemsOf(data);
        if (!items.length) return '';
        const v = viewOf(data), contexts = [...new Set(items.map(i => i.context || NO_CONTEXT))].sort(), code = items.some(i => !i.isRepo);
        const option = (value, label, current) => `<option value="${esc(value)}"${value === current ? ' selected' : ''}>${esc(label)}</option>`;
        return `<div class="vtr ghx" data-ghx-source="${source}">
            <p class="vtr-note">Text matches in the order of GitHub. A match can be unrelated and says nothing about the repository or its owner.</p>
            ${data.note ? `<p class="vtr-note is-warn" role="status">${esc(data.note)}</p>` : ''}
            <div class="vtr-rel-head mnw-tools"><input type="search" class="sigma-search-input" data-ghx="q" value="${esc(v.q)}" placeholder="Filter, for example apt -delphi" title="A minus sign before a word hides results with this word" aria-label="Filter loaded results. A minus sign before a word hides results with this word">
                ${code ? `<select class="sigma-filter-select" data-ghx="context" aria-label="File context">${option('', 'All file contexts', v.context)}${contexts.map(c => option(c, c, v.context)).join('')}</select>` : ''}
                ${items.some(i => i.exact) ? `<select class="sigma-filter-select" data-ghx="match" aria-label="Kind of match">${option('', 'All matches', v.match)}${option('exact', 'Exact text only', v.match)}</select>` : ''}</div>
            <div data-ghx-list>${listHtml(data)}</div><div data-ghx-more>${moreHtml(data)}</div></div>`;
    }

    /** Below the state of a lookup without results or with an error. */
    function stateExtra(data, source) {
        if (!data || typeof data !== 'object') return '';
        const check = source === 'github_repos' && data.error && data.check_repositories;
        return `<div class="vtr ghx" data-ghx-source="${source}">${data.note && !data.lookup_status ? `<p class="vtr-note">${esc(data.note)}</p>` : ''}${rateHtml(data.rate_limit)}
            ${check ? `<div class="ghx-load"><button type="button" class="sigma-btn-secondary" data-ghx="check">Check Repositories</button><span class="vtr-note">One GitHub request for each configured repository</span></div><div data-ghx-check></div>` : ''}</div>`;
    }

    const savedRepos = () => (localStorage.getItem('ioc_github_repos') || '').split(/\r?\n/).map(r => r.trim()).filter(Boolean);
    async function ask(body) {
        const response = await fetch(`${API_BASE}/api/github-lazy`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...body, github_key: localStorage.getItem('ioc_github_key') || '' }) });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(text(data.detail) || `HTTP ${response.status}`);
        return data;
    }
    async function loadMore(root, data, source, run) {
        const v = viewOf(data), button = root.querySelector('[data-ghx=more]');
        button.disabled = true;
        button.textContent = 'Loading...';
        v.message = '';
        try {
            const page = Math.floor(fetchedOf(data) / v.size) + 1;
            const next = await ask({ kind: source === 'github_repos' ? 'curated-search' : data.type === 'repository' ? 'repo-search' : 'search', query: data.query || run.indicator,
                query_type: data.query_type || run.type, page, per_page: v.size, ...(source === 'github_repos' ? { github_repos: savedRepos() } : {}) });
            if (next.rate_limit) data.rate_limit = next.rate_limit;
            if (next.error) v.message = `The next results could not be loaded. ${next.error}`;
            else {
                const name = Array.isArray(data.items) ? 'items' : 'data', known = new Set(itemsOf(data).map(i => i.key));
                const added = list(next.items).filter(r => !known.has(itemOf(r).key));
                data[name] = [...data[name], ...added];
                // An empty page means that GitHub has nothing further, whatever total it reported.
                Object.assign(data, { fetched: list(next.items).length ? page * v.size : LIMIT, incomplete_results: data.incomplete_results || next.incomplete_results });
                if (!added.length) v.message = 'GitHub returned no further results.';
            }
        } catch (error) { v.message = `The next results could not be loaded. ${error.message}`; }
        if (!root.isConnected) return;
        root.querySelector('[data-ghx-list]').innerHTML = listHtml(data);
        root.querySelector('[data-ghx-more]').innerHTML = moreHtml(data);
    }
    const CHECK = { available: ['Available', 'valid'], moved: ['Moved', 'medium'], unavailable: ['Not available', 'high'], invalid: ['Invalid entry', 'high'], not_searched: ['Not searched', 'neutral'], unknown: ['Not checked', 'neutral'] };
    function checkHtml(result) {
        return `<ul class="ghx-check">${list(result.repositories).map(r => { const [label, tone] = CHECK[r.state] || CHECK.unknown; return `<li><code>${esc(r.name)}</code> ${M.badge(tone, label)}${r.note ? ` <span class="hd-muted">${esc(r.note)}</span>` : ''}</li>`; }).join('')}</ul>
            <p class="vtr-note">Your list was not changed. Repositories marked as moved or not available are left out of the next searches for six hours, and every result says so. Run the source again to search the others, or edit the list under Settings, GitHub.</p>${rateHtml(result.rate_limit)}`;
    }
    async function checkRepos(root, button) {
        const box = root.querySelector('[data-ghx-check]');
        button.disabled = true;
        box.innerHTML = '<p class="vtr-note" role="status">Checking...</p>';
        try { box.innerHTML = checkHtml(await ask({ kind: 'check-repos', github_repos: savedRepos() })); }
        catch (error) { box.innerHTML = `<p class="vtr-note is-warn" role="alert">The check failed: ${esc(error.message)}</p>`; }
        button.disabled = false;
    }

    function contextOf(el) {
        const root = el.closest('.ghx'), run = window.IocSearch.runFor(root.closest('.result-block')), source = root.dataset.ghxSource;
        return { root, run, source, data: run?.results?.[source] };
    }
    function change(el, apply) {
        const { root, data } = contextOf(el);
        if (!data) return;
        apply(viewOf(data));
        root.querySelector('[data-ghx-list]').innerHTML = listHtml(data);
    }
    document.addEventListener('input', event => { if (event.target.dataset?.ghx === 'q') change(event.target, v => { v.q = event.target.value; }); });
    document.addEventListener('change', event => {
        const el = event.target, key = el.dataset?.ghx;
        if (key === 'size') { const { data } = contextOf(el); if (data) viewOf(data).size = Number(el.value); }
        else if (['context', 'match'].includes(key)) change(el, v => { v[key] = el.value; });
    });
    document.addEventListener('click', event => {
        const el = event.target.closest?.('button[data-ghx]');
        if (!el) return;
        const { root, run, source, data } = contextOf(el);
        if (el.dataset.ghx === 'check') checkRepos(root, el);
        else if (el.dataset.ghx === 'more' && data) loadMore(root, data, source, run);
        else if (el.dataset.ghx === 'reset') {
            change(el, v => Object.assign(v, { q: '', context: '', match: '' }));
            root.querySelectorAll('.mnw-tools [data-ghx]').forEach(field => { field.value = ''; });
        }
    });

    window.IocGithub = { html, stateExtra, rateHtml, itemsOf, selected, viewOf, listHtml, moreHtml, checkHtml };
})();

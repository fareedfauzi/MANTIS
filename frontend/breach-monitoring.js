// Breach Monitoring: public breach reports, the HaveIBeenPwned catalog and Leak-Lookup checks.
(function () {
    const { escapeHtml: esc, icon, badge, formatDate, plainText, safeUrl, openModal, stateHtml, country, countryFact } = window.MantisUtils;
    const $ = id => document.getElementById(id);
    const api = path => `${typeof API_BASE === 'string' ? API_BASE : ''}/api/breach-watcher/${path}`;
    const number = value => Number(value || 0).toLocaleString();
    const plural = (n, word) => `${number(n)} ${word}${n === 1 ? '' : 's'}`;

    const VERIFICATION = {
        confirmed: { label: 'Confirmed', tone: 'valid', note: 'Reported by the organization or a regulator, or verified by HaveIBeenPwned.' },
        reported: { label: 'Reported', tone: 'status', note: 'Described in news coverage. MANTIS has not assessed it further.' },
        unverified: { label: 'Unverified claim', tone: 'medium', note: 'Claimed by a threat actor or an unnamed source. The organization may not have confirmed it.' },
    };
    const verificationOf = item => VERIFICATION[item.verification] || VERIFICATION.reported;
    const verificationBadge = item => badge(verificationOf(item).tone, verificationOf(item).label, verificationOf(item).note);

    const feed = { page: 1, pageSize: 24, items: [], view: 'cards', request: 0, loaded: false };
    const hibp = { page: 1, pageSize: 25, items: [], latest: null, request: 0, loaded: false };

    async function getJson(url, options) {
        const res = await fetch(url, options);
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(typeof body.detail === 'string' ? body.detail : `The request failed (HTTP ${res.status}).`);
        return body;
    }
    const failed = (title, error) => stateHtml('error', title, error.message === 'Failed to fetch' ? 'MANTIS could not be reached.' : error.message);
    const hidePager = id => { $(id).style.display = 'none'; };

    // ---- Live Breach Feed ----
    const titleOf = item => plainText(item.organization || item.title);
    const sourcesOf = item => [...new Set((item.reports || [item]).map(r => r.source))];
    const actorOf = item => item.actor ? plainText(item.actor) : '';

    function feedCard(item, index) {
        const sources = sourcesOf(item);
        const facts = [['Threat actor', actorOf(item)], ['Country', item.country], ['Sector', item.sector], ['Accounts', item.accounts ? number(item.accounts) : '']].filter(f => f[1]);
        // Structured sources repeat the facts in their summary, so only news reports show it.
        const text = item.type === 'rss' ? plainText(item.summary) : plainText(item.data_exposed);
        return `<article class="sigma-rule-card tgm-card">
            <div class="sigma-card-top">${verificationBadge(item)}<span class="tgm-time">${esc(formatDate(item.published))}</span></div>
            <h3 class="sigma-rule-card-title">${esc(titleOf(item))}</h3>
            ${facts.length ? `<dl class="hd-meta-list">${facts.map(([k, v]) => `<dt>${k}</dt><dd>${countryFact(k, plainText(v))}</dd>`).join('')}</dl>` : ''}
            ${text ? `<p class="sigma-rule-card-desc">${esc(text)}</p>` : ''}
            <div class="sigma-card-footer tgm-card-end"><span class="hd-muted">${esc(sources[0])}${sources.length > 1 ? ` and ${plural(sources.length - 1, 'more source')}` : ''}</span>
                <button type="button" class="sigma-btn-secondary hd-small" data-bw-incident="${index}">Details</button></div></article>`;
    }
    function feedTable(items) {
        return `<div class="hd-table-wrap"><table class="hd-table"><thead><tr><th>Organization</th><th>Threat Actor</th><th>Country</th><th>Reported</th><th>Status</th><th>Sources</th><th></th></tr></thead><tbody>${items.map((item, i) => `<tr>
            <td><strong class="hd-clip" title="${esc(titleOf(item))}">${esc(titleOf(item))}</strong></td><td>${esc(actorOf(item) || '–')}</td><td>${country(item.country) || '–'}</td>
            <td>${esc(formatDate(item.published))}</td><td>${verificationBadge(item)}</td><td><span class="hd-clip hd-clip-short" title="${esc(sourcesOf(item).join(', '))}">${esc(sourcesOf(item).join(', '))}</span></td>
            <td><button type="button" class="sigma-btn-secondary hd-small" data-bw-incident="${i}">Details</button></td></tr>`).join('')}</tbody></table></div>`;
    }
    function renderFeed() {
        const list = $('bw-live-feed-list');
        const cards = feed.view === 'cards';
        list.className = cards ? 'sigma-rules-grid hd-even-grid hd-grid-4' : '';
        list.innerHTML = cards ? feed.items.map(feedCard).join('') : feedTable(feed.items);
        document.querySelectorAll('[data-bw-view]').forEach(b => b.classList.toggle('active', b.dataset.bwView === feed.view));
    }
    async function loadFeed(page = 1, refresh = false) {
        const request = ++feed.request;
        const list = $('bw-live-feed-list');
        if (!feed.loaded || refresh) { list.className = ''; list.innerHTML = stateHtml('loading', 'Loading breach reports'); hidePager('bw-live-feed-pagination'); }
        $('bw-refresh-btn').disabled = true;
        const query = $('bw-feed-search').value.trim(), source = $('bw-feed-source-filter').value, verification = $('bw-feed-status-filter').value;
        try {
            const data = await getJson(api(`feed?${new URLSearchParams({ page, page_size: feed.pageSize, query, source, verification, ...(refresh ? { refresh: 'true' } : {}) })}`));
            if (request !== feed.request) return;
            feed.loaded = true;
            feed.items = data.items || [];
            feed.page = data.pagination.page;
            const select = $('bw-feed-source-filter');
            select.innerHTML = '<option value="">All sources</option>' + Object.entries(data.sources || {}).sort().map(([name, n]) => `<option value="${esc(name)}">${esc(name)} (${number(n)})</option>`).join('');
            select.value = source;
            const counts = data.counts || {};
            $('bw-metric-incidents').textContent = number((counts.confirmed || 0) + (counts.reported || 0) + (counts.unverified || 0));
            for (const level of Object.keys(VERIFICATION)) $(`bw-metric-${level}`).textContent = number(counts[level]);
            const missing = data.unavailable_sources || [];
            $('bw-feed-notice').hidden = !missing.length || !data.reports;
            $('bw-feed-notice').textContent = `No reports from ${missing.join(', ')}. ${missing.length === 1 ? 'This source' : 'These sources'} could not be read or had nothing to list.`;
            if (feed.items.length) renderFeed();
            else {
                list.className = '';
                list.innerHTML = query || source || verification ? stateHtml('search', 'No matching reports', 'Try a different search or reset the filters.')
                    : stateHtml('error', 'No breach reports available', 'None of the public sources could be read. Refresh the feed to try again.');
            }
            window.renderPager($('bw-live-feed-pagination'), { page: feed.page, pageSize: feed.pageSize, total: data.pagination.total, noun: 'incidents',
                onGo: next => loadFeed(next).then(() => $('bw-subtab-live-feed').scrollIntoView({ block: 'start' })) });
        } catch (error) {
            if (request !== feed.request) return;
            list.className = '';
            list.innerHTML = failed('Breach reports could not be loaded', error);
            hidePager('bw-live-feed-pagination');
        } finally {
            if (request === feed.request) $('bw-refresh-btn').disabled = false;
        }
    }
    function openIncident(item) {
        const facts = [['Threat actor', actorOf(item)], ['Country', item.country], ['Sector', item.sector], ['Reported', formatDate(item.published)],
            ['Accounts', item.accounts ? number(item.accounts) : ''], ['Data', plainText(item.data_exposed)]].filter(f => f[1]);
        const reports = item.reports || [item];
        openModal({
            title: titleOf(item), tag: verificationBadge(item),
            body: `<p class="hd-muted">${esc(verificationOf(item).note)}${item.actor ? ' Threat actor names come from the listing and are not confirmed.' : ''}</p>
                <dl class="hd-meta-list">${facts.map(([k, v]) => `<dt>${k}</dt><dd>${countryFact(k, v)}</dd>`).join('')}</dl>
                <h4 class="mantis-section">${reports.length > 1 ? `${reports.length} related reports` : 'Report'}</h4>
                ${reports.map(r => `<div class="hd-occurrence"><div class="sigma-card-top"><strong>${esc(r.source)}</strong>${verificationBadge(r)}</div>
                    <p>${esc(plainText(r.title))}</p><p class="hd-muted">${esc(plainText(r.summary))}</p>
                    <div class="hd-action-row"><span class="hd-muted">${esc(formatDate(r.published))}</span>${safeUrl(r.url) ? `<a class="tgm-link" href="${esc(safeUrl(r.url))}" target="_blank" rel="noopener noreferrer">Open report ${icon('open_in_new')}</a>` : ''}</div></div>`).join('')}`,
        });
    }

    // ---- HaveIBeenPwned catalog ----
    const classLabels = (breach, limit) => {
        const all = breach.DataClasses || [];
        return all.slice(0, limit).join(', ') + (all.length > limit ? ` and ${all.length - limit} more` : '');
    };
    const hibpBadge = b => b.IsFabricated ? badge('medium', 'Fabricated', 'HaveIBeenPwned considers this data likely fabricated.')
        : b.IsVerified ? badge('valid', 'Verified', 'HaveIBeenPwned considers this breach legitimate.') : badge('medium', 'Unverified', 'HaveIBeenPwned could not establish that this breach is legitimate.');

    function renderCatalog() {
        const from = (hibp.page - 1) * hibp.pageSize;
        const wrap = $('bw-hibp-list-wrap');
        const query = $('bw-hibp-search').value.trim();
        if (!hibp.items.length) {
            wrap.innerHTML = query ? stateHtml('search', 'No matching breaches', 'Search by breach name, domain or data type.') : stateHtml('error', 'The catalog is empty', 'Refresh the catalog to try again.');
        } else {
            wrap.innerHTML = `<div class="hd-table-wrap"><table class="hd-table bwm-catalog"><colgroup><col><col><col><col><col><col><col></colgroup>
                <thead><tr><th>Breach</th><th>Breach Date</th><th>Added</th><th>Accounts</th><th>Data Types</th><th>Status</th><th></th></tr></thead><tbody>${hibp.items.slice(from, from + hibp.pageSize).map((b, i) => `<tr>
                <td><strong class="hd-clip">${esc(b.Title || b.Name)}</strong><span class="hd-clip">${esc(b.Domain || 'No domain')}</span></td>
                <td>${esc(formatDate(b.BreachDate))}</td><td>${esc(formatDate(String(b.AddedDate || '').slice(0, 10)))}</td><td>${number(b.PwnCount)}</td>
                <td><span class="hd-clip" title="${esc((b.DataClasses || []).join(', '))}">${esc(classLabels(b, 3))}</span></td><td>${hibpBadge(b)}</td>
                <td><button type="button" class="sigma-btn-secondary hd-small" data-bw-breach="${from + i}">Inspect</button></td></tr>`).join('')}</tbody></table></div>`;
        }
        window.renderPager($('bw-hibp-pagination'), { page: hibp.page, pageSize: hibp.pageSize, total: hibp.items.length, noun: 'breaches',
            onGo: page => { hibp.page = page; renderCatalog(); $('bw-subtab-hibp-catalog').scrollIntoView({ block: 'start' }); } });
    }
    async function loadCatalog(refresh = false) {
        const request = ++hibp.request;
        const query = $('bw-hibp-search').value.trim();
        if (!hibp.loaded || refresh) { $('bw-hibp-list-wrap').innerHTML = stateHtml('loading', 'Loading the HaveIBeenPwned catalog'); hidePager('bw-hibp-pagination'); }
        $('bw-hibp-refresh').disabled = true;
        try {
            const data = await getJson(api(`hibp/breaches?${new URLSearchParams({ search: query, ...(refresh ? { refresh: 'true' } : {}) })}`));
            const items = Array.isArray(data) ? data : data.breaches || data.items || [];
            if (request !== hibp.request) return;
            hibp.loaded = true;
            hibp.items = items;
            hibp.page = 1;
            if (!query) {
                $('bw-metric-hibp').textContent = number(items.length);
                $('bw-metric-pwned').textContent = number(items.reduce((sum, b) => sum + (b.PwnCount || 0), 0));
                hibp.latest = items.reduce((best, b) => !best || String(b.AddedDate) > String(best.AddedDate) ? b : best, null);
                const latest = hibp.latest;
                $('bw-hibp-hero-container').innerHTML = latest ? `<div class="sigma-panel bwm-latest"><div><span class="hd-muted">Latest addition, ${esc(formatDate(String(latest.AddedDate || '').slice(0, 10)))}</span>
                    <strong>${esc(latest.Title || latest.Name)}</strong><span class="hd-muted">${plural(latest.PwnCount || 0, 'account')} · ${esc(classLabels(latest, 4))}</span></div>
                    <button type="button" class="sigma-btn-secondary hd-small" data-bw-breach="latest">Inspect</button></div>` : '';
            }
            renderCatalog();
        } catch (error) {
            if (request !== hibp.request) return;
            $('bw-hibp-list-wrap').innerHTML = failed('The catalog could not be loaded', error);
            hidePager('bw-hibp-pagination');
        } finally {
            if (request === hibp.request) $('bw-hibp-refresh').disabled = false;
        }
    }
    function openBreach(b) {
        const flags = [['IsSensitive', 'Sensitive breach'], ['IsRetired', 'Retired'], ['IsSpamList', 'Spam list'], ['IsMalware', 'Collected by malware'], ['IsStealerLog', 'Stealer logs'], ['IsSubscriptionFree', 'Not subscription restricted']]
            .filter(([key]) => key !== 'IsSubscriptionFree' && b[key]).map(f => f[1]);
        const facts = [['Domain', b.Domain], ['Breach date', formatDate(b.BreachDate)], ['Added', formatDate(b.AddedDate)], ['Updated', formatDate(b.ModifiedDate)],
            ['Accounts', number(b.PwnCount)], ['Notes', flags.join(', ')]].filter(f => f[1]);
        openModal({
            title: b.Title || b.Name, tag: hibpBadge(b),
            body: `<dl class="hd-meta-list">${facts.map(([k, v]) => `<dt>${k}</dt><dd>${countryFact(k, v)}</dd>`).join('')}</dl>
                <h4 class="mantis-section">Description</h4><p>${esc(plainText(b.Description) || 'No description.')}</p>
                <h4 class="mantis-section">Data types</h4><div class="mantis-chips">${(b.DataClasses || []).map(c => `<span class="mantis-chip">${esc(c)}</span>`).join('')}</div>`,
            footer: `<a class="sigma-btn-secondary" href="https://haveibeenpwned.com/Breach/${encodeURIComponent(b.Name)}" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} View on HaveIBeenPwned</a>`,
        });
    }

    // ---- Leak-Lookup ----
    // The server decides which domains can be checked and returns only the names of breach databases.
    let leakRequest = 0;
    const leakKey = () => ($('leaklookup-key')?.value || localStorage.getItem('ioc_leaklookup_key') || '').trim();
    async function openLeakLookup() {
        const box = $('bw-ll-results'), form = $('bw-ll-form'), request = ++leakRequest;
        box.innerHTML = stateHtml('loading', 'Loading');
        form.hidden = true;
        try {
            const state = await getJson(api('leak-lookup/status'));
            if (request !== leakRequest) return;
            const own = !!leakKey() || state.key === 'own';
            $('bw-ll-access').textContent = !state.enabled ? '' : own ? 'Your own API key is used.' : state.key === 'shared' ? 'The key that your administrator shares is used.' : '';
            if (!state.enabled) {
                box.innerHTML = stateHtml('empty', 'Leak-Lookup checks are turned off', 'An administrator turns them on with MANTIS_LEAKLOOKUP_DOMAINS, after checking the contract with Leak-Lookup.');
                return;
            }
            if (!own && !state.key) {
                box.innerHTML = stateHtml('empty', 'Leak-Lookup needs an API key', 'Add your key in Settings, API Keys.', '<button type="button" class="sigma-btn-secondary" data-bw-keys>Open Settings</button>');
                return;
            }
            $('bw-ll-domain').innerHTML = state.domains.map(d => `<option value="${esc(d)}">${esc(d)}</option>`).join('');
            form.hidden = false;
            box.innerHTML = stateHtml('search', 'Choose a domain to check', 'Each check sends one request to Leak-Lookup.');
        } catch (error) {
            if (request === leakRequest) box.innerHTML = failed('Leak-Lookup could not be opened', error);
        }
    }
    const LEAK_ERRORS = {
        auth: 'Leak-Lookup did not accept the API key. Check it in Settings, API Keys.', plan: 'Your Leak-Lookup plan does not include this check.', denied: 'Your Leak-Lookup plan does not include this check.',
        rate_limit: 'Leak-Lookup reached its request limit. Try again later.', credits: 'The Leak-Lookup account has no requests left.',
    };
    async function searchLeaks() {
        const query = $('bw-ll-domain').value, box = $('bw-ll-results'), button = $('bw-ll-search-btn');
        const request = ++leakRequest;
        box.innerHTML = stateHtml('loading', 'Checking Leak-Lookup');
        button.disabled = true;
        try {
            const data = await getJson(api('leak-lookup/search'), { method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ query, query_type: 'domain', key: leakKey() }) });
            if (request !== leakRequest) return;
            if (data.error) {
                box.innerHTML = stateHtml('error', 'The check could not be completed', LEAK_ERRORS[data.error_code] || data.error);
                return;
            }
            if (!data.listed) {
                box.innerHTML = stateHtml('search', `${data.domain} is not listed`, 'Leak-Lookup has no entry for this domain. That does not prove it was never exposed.');
                return;
            }
            const names = data.databases, hidden = data.total - names.length;
            box.innerHTML = `<div class="hd-alert warn"><div><strong>${esc(data.domain)} is listed in ${plural(data.total, 'breach database')}</strong><br>
                This does not show that your organization was compromised: entries are often old, copied between collections, or come from other services. MANTIS shows the names of the databases only and does not save them.</div></div>
                ${names.length > 8 ? `<div class="tgm-toolbar"><div class="sigma-search-wrap">${icon('search')}<input type="text" id="bw-ll-db-filter" class="sigma-search-input" placeholder="Filter databases" aria-label="Filter databases"></div><span id="bw-ll-filter-count" class="hd-muted">${plural(names.length, 'database')}</span></div>` : ''}
                <div class="hd-table-wrap"><table class="hd-table"><thead><tr><th>Breach Database</th></tr></thead><tbody>${names.map(name => `<tr data-bw-db="${esc(name.toLowerCase())}"><td>${esc(name)}</td></tr>`).join('')}</tbody></table></div>
                <p class="hd-muted">Source: Leak-Lookup, checked ${esc(formatDate(data.checked_at))}.${hidden > 0 ? ` ${plural(hidden, 'name')} could not be shown.` : ''}</p>`;
        } catch (error) {
            if (request === leakRequest) box.innerHTML = failed('The check could not be completed', error);
        } finally {
            button.disabled = false;
        }
    }

    // ---- Page ----
    const activeTab = () => document.querySelector('[data-bw-tab].active')?.dataset.bwTab || 'live-feed';
    function loadActive() {
        if (activeTab() === 'live-feed' && !feed.loaded) loadFeed();
        if (activeTab() === 'hibp-catalog' && !hibp.loaded) loadCatalog();
        if (activeTab() === 'leak-lookup') openLeakLookup();
    }
    function selectTab(key) {
        document.querySelectorAll('[data-bw-tab]').forEach(b => b.classList.toggle('active', b.dataset.bwTab === key));
        document.querySelectorAll('#breach-watcher-pane .sigma-view').forEach(v => v.classList.toggle('active', v.id === `bw-subtab-${key}`));
        window.dispatchEvent(new Event('mantis:subtab'));
        loadActive();
    }
    const debounce = (fn, ms = 300) => { let timer; return () => { clearTimeout(timer); timer = setTimeout(fn, ms); }; };

    function bind() {
        const pane = $('breach-watcher-pane');
        if (!pane) return;
        pane.addEventListener('click', event => {
            const el = event.target.closest('button');
            if (!el) return;
            const data = el.dataset;
            if (data.bwTab) selectTab(data.bwTab);
            else if (data.bwView) { feed.view = data.bwView; if (feed.items.length) renderFeed(); }
            else if (data.bwIncident) openIncident(feed.items[data.bwIncident]);
            else if (data.bwBreach) openBreach(data.bwBreach === 'latest' ? hibp.latest : hibp.items[data.bwBreach]);
            else if ('bwKeys' in data) window.openSettingsSection?.('api');
            else if (el.id === 'bw-refresh-btn') loadFeed(1, true);
            else if (el.id === 'bw-hibp-refresh') loadCatalog(true);
            else if (el.id === 'bw-feed-reset') { $('bw-feed-search').value = $('bw-feed-source-filter').value = $('bw-feed-status-filter').value = ''; loadFeed(); }
        });
        $('bw-feed-search').addEventListener('input', debounce(() => loadFeed()));
        $('bw-feed-source-filter').addEventListener('change', () => loadFeed());
        $('bw-feed-status-filter').addEventListener('change', () => loadFeed());
        $('bw-hibp-search').addEventListener('input', debounce(() => loadCatalog()));
        $('bw-ll-form').addEventListener('submit', event => { event.preventDefault(); searchLeaks(); });
        $('bw-ll-results').addEventListener('input', event => {
            if (event.target.id !== 'bw-ll-db-filter') return;
            const term = event.target.value.trim().toLowerCase();
            const rows = [...$('bw-ll-results').querySelectorAll('[data-bw-db]')];
            rows.forEach(row => { row.hidden = !row.dataset.bwDb.includes(term); });
            $('bw-ll-filter-count').textContent = `${rows.filter(r => !r.hidden).length} of ${rows.length} databases`;
        });
    }
    bind();
    window.openBreachWatcher = loadActive;
})();

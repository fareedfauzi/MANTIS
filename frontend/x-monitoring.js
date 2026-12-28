// X Monitoring: posts of monitored accounts, collected through twitterapi.io or the official X API.
(function () {
    const { escapeHtml: esc, icon, badge, formatDate, openModal, stateHtml, getJson, menuHtml, copyText, showProgress, safeUrl, defangIoc } = window.MantisUtils;
    const $ = id => document.getElementById(id);
    const number = value => Number(value || 0).toLocaleString();
    const plural = (n, word) => `${number(n)} ${word}${n === 1 ? '' : 's'}`;
    const post = (path, body) => getJson(`/api/x-monitor/${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
    const notify = message => window.showNotification?.(message);

    const state = { page: 1, category: 'all', data: null, request: 0, manageQuery: '', watching: null, view: localStorage.getItem('mantis_xm_view') === 'feed' ? 'feed' : 'gallery', remote: localStorage.getItem('mantis_xm_remote_pictures') === '1', shown: new Set(), opened: false };
    const PROVIDER_STATE = { ok: ['valid', 'Working'], untested: ['status', 'Not tested yet'], auth: ['high', 'Key rejected'], credits: ['medium', 'Credit limit reached'], rate_limited: ['medium', 'Rate limited'] };
    const ACCOUNT_STATE = { pending: 'Waiting for the first check', active: 'Working', collecting: 'Collecting', timeout: 'Timed out', provider_error: 'Provider error', unavailable: 'Account unavailable', private: 'Protected account' };
    const KINDS = [['domain', 'Domains'], ['ip', 'IP addresses'], ['hash', 'Hashes'], ['cve', 'CVEs']];
    const TOPICS = { malware: 'Malware', vulnerabilities: 'Vulnerability', infrastructure: 'Infrastructure', campaigns: 'Campaign', ransomware: 'Ransomware' };
    const ACTIVITY = { running: ['status', 'Collecting now'], recent: ['valid', 'Collected recently'], historical: ['neutral', 'Historical posts'], never: ['neutral', 'Not collected yet'] };

    const stored = name => (localStorage.getItem(name) || '').trim();
    function credentials() {
        const saved = stored('ioc_x_provider');
        const provider = saved === 'x_official' || (!saved && !stored('ioc_twitter_key') && stored('ioc_x_official_key')) ? 'x_official' : 'twitterapi';
        const key = stored(provider === 'x_official' ? 'ioc_x_official_key' : 'ioc_twitter_key');
        return { provider, key, chosen: Boolean(saved || key) };
    }

    function build() {
        const pane = $('x-monitor-pane');
        if (pane.dataset.ready) return;
        pane.dataset.ready = '1';
        const isAdmin = window.MantisAuth?.isAdmin ? window.MantisAuth.isAdmin() : true;
        pane.innerHTML = `<header class="page-header"><div class="page-header-main"><div class="page-header-title-row"><span class="xmon-xmark page-header-icon xm-logo" role="img" aria-label="X"></span>
                <h1 class="page-header-title">X Monitoring</h1></div><p class="page-header-description">Follow public X accounts and review their posts in one timeline.</p></div>
                <div class="page-header-actions">${isAdmin ? `<button type="button" class="sigma-btn-secondary hd-tool" data-xm="manage">${icon('manage_accounts')} Manage Accounts</button>
                    <button type="button" id="xm-refresh" class="sigma-btn-primary hd-tool" data-xm="refresh">${icon('refresh')} Collect Posts</button>` : '<span class="hd-muted" style="font-size:.8rem;">Read-only timeline (Admin required to manage accounts or collect)</span>'}</div></header>
            <div class="sigma-content-area">
                <div id="xm-progress" class="hd-page-progress" hidden></div>
                <details id="xm-status" class="sigma-panel hd-fold"><summary>${icon('chevron_right', 'hd-fold-caret')}<strong>Collection Status</strong><span id="xm-status-line"></span><span id="xm-stats" class="hd-stats"></span></summary><div id="xm-status-body"></div></details>
                <div id="xm-notice"></div>
                <div class="tgm-toolbar">
                    <div class="sigma-search-wrap">${icon('search')}<input type="text" id="xm-search" class="sigma-search-input" placeholder="Search posts, accounts, hashtags or indicators" aria-label="Search posts"></div>
                    <select id="xm-range" class="sigma-filter-select" aria-label="Date range"><option value="today">Today</option><option value="24h">Last 24 hours</option><option value="7d" selected>Last 7 days</option><option value="30d">Last 30 days</option><option value="all">All stored posts</option><option value="custom">Custom dates</option></select>
                    <span id="xm-dates" class="xm-dates" hidden><input type="date" id="xm-start" class="hd-input" aria-label="Start date"><span class="hd-muted">to</span><input type="date" id="xm-end" class="hd-input" aria-label="End date"></span>
                    <select id="xm-sort" class="sigma-filter-select" aria-label="Order"><option value="newest">Newest first</option><option value="oldest">Oldest first</option><option value="relevance">Threat intelligence first</option><option value="indicators">Most indicators first</option></select>
                    <button type="button" class="sigma-btn-secondary hd-tool" data-xm="filters" aria-expanded="false" aria-controls="xm-filters">${icon('tune')} <span id="xm-filter-label">Filters</span></button>
                </div>
                <div id="xm-filters" class="tgm-toolbar" hidden>
                    <select id="xm-account" class="sigma-filter-select" aria-label="Account"><option value="">All accounts</option></select>
                    <select id="xm-entity" class="sigma-filter-select" aria-label="Post contents"><option value="">Any content</option><option value="domain">With domains</option><option value="ip">With IP addresses</option><option value="hash">With hashes</option><option value="cve">With CVEs</option><option value="url">With links</option><option value="media">With media</option></select>
                    <button type="button" class="sigma-btn-secondary hd-tool" data-xm="reset">Reset filters</button>
                </div>
                <div id="xm-categories" class="xm-categories" role="group" aria-label="Category"></div>
                <div class="xm-bar"><span id="xm-count" class="hd-muted" role="status"></span>
                    <label class="xm-remote" title="X receives your IP address when your browser loads a picture"><input type="checkbox" id="xm-remote"> Load pictures from X</label>
                    <span class="xm-views" role="group" aria-label="Layout"><button type="button" data-xm="view" data-value="gallery">Gallery</button><button type="button" data-xm="view" data-value="feed">Feed</button></span></div>
                <div id="xm-list"></div>
                <div id="xm-pager" class="sigma-pagination-bar tgm-pager" style="display: none;"><span class="sigma-pagination-info"></span><div class="sigma-pagination-controls"></div></div>
            </div>`;
        pane.addEventListener('click', onClick);
        $('xm-remote').checked = state.remote;
        $('xm-remote').addEventListener('change', event => setRemote(event.target));
        // A picture that cannot be loaded gives way to the initial or to a short text.
        pane.addEventListener('error', event => {
            const image = event.target;
            if (image.tagName !== 'IMG') return;
            if (image.dataset.avatar) image.outerHTML = `<span class="xm-initial">${esc(image.dataset.avatar)}</span>`;
            else image.closest('.xm-thumb').innerHTML = '<span class="xm-nothumb">Picture not available</span>';
        }, true);
        let timer;
        $('xm-search').addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => load(1), 300); });
        ['xm-account', 'xm-entity', 'xm-sort', 'xm-start', 'xm-end'].forEach(id => $(id).addEventListener('change', () => load(1)));
        $('xm-range').addEventListener('change', () => {
            const custom = $('xm-range').value === 'custom';
            $('xm-dates').hidden = !custom;
            if (!custom || $('xm-start').value || $('xm-end').value) load(1);
        });
    }

    const filters = () => ({ q: $('xm-search').value.trim(), range: $('xm-range').value, account: $('xm-account').value, entity: $('xm-entity').value, sort: $('xm-sort').value,
        start_date: $('xm-start').value, end_date: $('xm-end').value, category: state.category, page: state.page, page_size: 24 });

    const narrowed = () => Boolean(filters().q || $('xm-account').value || $('xm-entity').value || state.category !== 'all');
    async function load(page = state.page) {
        state.page = page;
        const request = ++state.request, list = $('xm-list');
        if (!state.data) { list.className = ''; list.innerHTML = stateHtml('loading', 'Loading posts'); }
        try {
            const data = await post('dashboard', filters());
            if (request !== state.request) return;
            state.data = data;
            // Without recent posts the page starts with what is stored, and says that it is old.
            const first = !state.opened;
            state.opened = true;
            if (first && !data.posts.length && data.collection.newest_post_at && $('xm-range').value === '7d' && !narrowed()) {
                $('xm-range').value = 'all';
                return load(1);
            }
            render();
            if (data.collection.running?.total && !state.watching) watch();
        } catch (error) {
            if (request !== state.request) return;
            list.className = '';
            list.innerHTML = stateHtml('error', 'The timeline could not be loaded', error.message);
            $('xm-pager').style.display = 'none';
        }
    }

    function render() {
        const { stats, collection, categories, posts, pagination, accounts } = state.data;
        $('xm-stats').innerHTML = [[stats.monitored_accounts, 'accounts'], [stats.total_posts, 'posts'], [stats.posts_today, 'today'], [stats.indicators, 'indicators in period']].map(([value, label]) => `<span><strong>${number(value)}</strong> ${label}</span>`).join('');
        renderStatus(collection, stats);
        const account = $('xm-account'), chosen = account.value;
        account.innerHTML = '<option value="">All accounts</option>' + accounts.map(a => `<option value="${esc(a.username)}">@${esc(a.username)}</option>`).join('');
        account.value = chosen;
        const active = ['xm-account', 'xm-entity'].filter(id => $(id).value).length;
        $('xm-filter-label').textContent = active ? `Filters (${active})` : 'Filters';
        // Categories without posts are left out, except the selected one.
        $('xm-categories').innerHTML = categories.filter(c => c.id === 'all' || c.count || c.id === state.category).map(c =>
            `<button type="button" class="xm-chip" aria-pressed="${c.id === state.category}" data-xm="category" data-value="${esc(c.id)}"><span>${esc(c.id === 'all' ? 'All posts' : c.label)}</span>${c.id !== 'all' && c.count ? ` <small>${number(c.count)}</small>` : ''}</button>`).join('');
        $('xm-categories').hidden = categories.filter(c => c.count && c.id !== 'all').length === 0 && state.category === 'all';
        const list = $('xm-list');
        $('xm-count').textContent = posts.length ? plural(pagination.total, 'post') : '';
        document.querySelectorAll('.xm-views button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.value === state.view)));
        if (posts.length) {
            list.className = `xm-feed ${state.view === 'feed' ? 'is-list' : ''}`;
            list.innerHTML = posts.map(card).join('');
            measure(list);
        } else {
            list.className = '';
            list.innerHTML = !accounts.length ? stateHtml('search', 'No accounts yet', 'Add public X accounts to follow their posts.', '<button type="button" class="sigma-btn-primary" data-xm="manage">Add accounts</button>')
                : narrowed() ? stateHtml('search', 'No matching posts', 'Try a wider date range or reset the filters.')
                    : stats.total_posts ? stateHtml('search', 'No posts in this period', 'Choose a wider date range or collect new posts.', '<button type="button" class="sigma-btn-secondary" data-xm="all">Show all stored posts</button>')
                        : stateHtml('search', 'No posts collected yet', 'Collect posts to fill the timeline.');
        }
        window.renderPager($('xm-pager'), { page: pagination.page, pageSize: pagination.page_size, total: pagination.total, noun: 'posts',
            onGo: next => load(next).then(() => $('x-monitor-pane').scrollIntoView({ block: 'start' })) });
    }

    const measure = root => root.querySelectorAll('.tgm-text').forEach(text => { text.nextElementSibling.hidden = text.scrollHeight <= text.clientHeight + 2; });

    function providerLine(collection) {
        const { provider, key } = credentials();
        const info = collection.providers[provider] || { label: provider, state: 'untested' };
        return { ...info, id: provider, configured: Boolean(key) };
    }
    function renderStatus(collection, stats) {
        const { accounts, last_run: run } = collection, provider = providerLine(collection);
        const [tone, name] = PROVIDER_STATE[provider.state] || ['medium', 'Not available'];
        const past = provider.checked_at && !provider.current;
        const label = past ? `${name} on ${formatDate(provider.checked_at)}. The state today is not known.` : name;
        const [mode, text] = ACTIVITY[collection.activity] || ACTIVITY.never;
        $('xm-status-line').innerHTML = `${badge(mode, text)}<span class="hd-muted">${collection.last_success_at ? `Last collection ${esc(formatDate(collection.last_success_at))}` : 'No successful collection yet'}</span>${past || provider.state === 'untested' || provider.state === 'ok' ? '' : badge(tone, `${provider.label}: ${name}`)}`;
        $('xm-notice').innerHTML = (collection.activity === 'historical' ? `<div class="hd-alert">${icon('history')}<span>These posts were collected up to ${esc(formatDate(collection.last_success_at))}. They do not show what the accounts post now.</span></div>` : '')
            + (collection.labels_outdated ? `<div class="hd-alert">${icon('label')}<span>The categories and indicators of the stored posts come from older rules. Ordinary links can be counted as indicators.${window.MantisAuth?.isAdmin?.() ? ' MANTIS makes a backup before it updates them. <button type="button" class="sigma-btn-secondary hd-small" data-xm="labels">Update Labels</button>' : ' An administrator can update them.'}</span></div>` : '');
        const facts = [
            ['Provider', provider.label], ['API key', provider.configured ? 'Saved in this browser' : `${window.MantisApiKeysUI.keyState(provider.id === 'x_official' ? 'x_official' : 'twitter', { browserOnly: true }).text} Without it, the server uses its own key if it has one.`],
            ['Last answer of the provider', past || !provider.checked_at ? label : `${label}, ${formatDate(provider.checked_at)}`],
            ['Accounts', `${number(accounts.active)} active, ${number(accounts.paused)} paused, ${number(accounts.due)} due for a check`],
            ['Never checked', number(accounts.never_checked)], ['Last attempt', formatDate(collection.last_attempt_at) || 'Never'],
            ['Last run', run?.finished_at ? `${formatDate(run.finished_at)}: ${number(run.checked)} of ${plural(run.selected, 'account')} checked, ${plural(run.inserted || 0, 'new post')}` : 'None recorded'],
        ];
        $('xm-status-body').innerHTML = `${provider.message && !past ? `<div class="hd-alert warn">${esc(provider.message)} <button type="button" class="sigma-btn-secondary hd-small" data-xm="settings">API Settings</button></div>` : ''}
            <div class="hd-fold-grid"><dl class="hd-meta-list">${facts.map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join('')}</dl>
            <dl class="hd-meta-list">${[['Domains', stats.domains], ['IP addresses', stats.ips], ['Hashes', stats.hashes], ['CVEs', stats.cves], ['Links, not counted as indicators', stats.urls]].map(([k, v]) => `<dt>${k}</dt><dd>${number(v)}</dd>`).join('')}<dt></dt><dd class="hd-muted">Different values in the selected period</dd></dl></div>
            ${collection.problems.length ? `<h4 class="mantis-section">Accounts with problems</h4><div class="hd-table-wrap"><table class="hd-table"><thead><tr><th>Account</th><th>Status</th><th>Details</th><th>Checked</th></tr></thead><tbody>${collection.problems.map(p =>
                `<tr><td>@${esc(p.username)}</td><td>${esc(ACCOUNT_STATE[p.status] || p.status)}</td><td>${esc(p.error || '–')}</td><td>${esc(formatDate(p.checked_at))}</td></tr>`).join('')}</tbody></table></div>` : ''}`;
    }

    /** Post text as safe HTML. Links are listed below the text, so no address in it can be opened by accident. */
    const textHtml = text => esc(text).replace(/(^|\s)([#@]\w+)/g, '$1<span class="tgm-hashtag">$2</span>');
    const isRemote = url => { try { const u = new URL(url); return u.protocol === 'https:' && u.hostname === 'pbs.twimg.com'; } catch { return false; } };
    const picturesOf = item => (item.media || []).map(m => m.preview || m.url).filter(isRemote);
    function small(url) { const u = new URL(url); if (u.pathname.startsWith('/media/')) u.searchParams.set('name', 'small'); return u.href; }
    const remoteAllowed = item => state.remote || state.shown.has(item.id);
    const initial = item => (item.author_display_name || item.author_username || 'X')[0].toUpperCase();

    function avatar(item) {
        const source = item.local_avatar || (state.remote && isRemote(item.author_avatar) ? item.author_avatar : '');
        return source ? `<img class="xm-initial" data-avatar="${esc(initial(item))}" src="${esc(source)}" alt="" loading="lazy" referrerpolicy="no-referrer">` : `<span class="xm-initial">${esc(initial(item))}</span>`;
    }
    /** A local picture is shown at once. A picture on X needs the setting or a click on this post. */
    function thumb(item, index) {
        const remote = picturesOf(item), source = item.local_image || (remote.length && remoteAllowed(item) ? small(remote[0]) : '');
        if (source) return `<button type="button" class="xm-thumb" data-xm="pictures" data-value="${index}" aria-label="Open the picture"><img src="${esc(source)}" alt="Picture of the post" loading="lazy" referrerpolicy="no-referrer">${remote.length > 1 ? `<span class="xm-more">${remote.length} pictures</span>` : ''}</button>`;
        if (remote.length) return `<button type="button" class="xm-thumb" data-xm="show" data-value="${index}" title="X receives your IP address when your browser loads a picture"><span class="xm-nothumb">${icon('image')}<span>${plural(remote.length, 'picture')} on X</span><span class="xm-show">Show</span></span></button>`;
        return item.media?.length ? '<div class="xm-thumb"><span class="xm-nothumb">Picture not available</span></div>' : '';
    }
    function found(item) {
        const groups = KINDS.map(([kind, label]) => [kind, label, item.entities?.[kind] || [], kind === 'domain' || kind === 'ip']);
        groups.push(['url', 'Reported addresses', item.reported_links || [], true]);
        const used = groups.filter(([, , values]) => values.length), total = used.reduce((sum, [, , values]) => sum + values.length, 0);
        if (!total) return '';
        return `<details class="xm-found"><summary>${plural(total, 'extracted value')}</summary>${used.map(([kind, label, values, defang]) => `<h4>${label}</h4><ul>${values.map(v => {
            const pivotBtn = kind === 'cve'
                ? `<button type="button" class="hd-copy" data-xm="cve" data-value="${esc(v)}" title="Open in Vulnerability Intelligence" aria-label="Open ${esc(v)} in Vulnerability Intelligence">${icon('shield')}</button>`
                : `<button type="button" class="hd-copy" data-xm="ioc" data-value="${esc(v)}" title="Prefill in IOC Search" aria-label="Prefill ${esc(v)} in IOC Search">${icon('search')}</button>`;
            const ctiBtn = `<button type="button" class="hd-copy" data-xm="cti" data-value="${esc(v)}" title="Search local CTI Articles" aria-label="Search ${esc(v)} in CTI Articles">${icon('article')}</button>`;
            return `<li><span class="hd-mono">${esc(defang ? defangIoc(v) : v)}</span>${pivotBtn}${ctiBtn}<button type="button" class="hd-copy" data-xm="copy" data-value="${esc(v)}" title="Copy" aria-label="Copy">${icon('content_copy')}</button></li>`;
        }).join('')}</ul>`).join('')}<p class="hd-muted">A mention does not prove that a value is malicious.</p></details>`;
    }
    function quoteContextHtml(item) {
        const parts = [];
        if (item.quoted_post && (item.quoted_post.text || item.quoted_post.author_username)) {
            parts.push(`<blockquote style="margin:6px 0;padding:6px 10px;border-left:2px solid var(--accent-color,#facc15);font-size:.82rem;background:rgba(255,255,255,.03);"><strong>Quoted${item.quoted_post.author_username ? ` @${esc(item.quoted_post.author_username)}` : ''}:</strong> ${esc(item.quoted_post.text || '(quoted text unavailable)')}</blockquote>`);
        } else if (item.is_quote) {
            parts.push(`<div class="hd-muted" style="font-size:.76rem;margin-top:4px;">Quoted post context unavailable locally${item.quoted_post_id ? ` (ID ${esc(item.quoted_post_id)})` : ''}.</div>`);
        }
        if (item.reply_to || item.conversation_id) {
            const metaBits = [item.reply_to ? `Reply to ${esc(item.reply_to)}` : '', item.conversation_id ? `Conversation ${esc(item.conversation_id)}` : ''].filter(Boolean).join(' · ');
            parts.push(`<div class="hd-muted" style="font-size:.75rem;margin-top:2px;">${metaBits}</div>`);
        }
        return parts.join('');
    }
    function card(item, index) {
        const kind = item.repost_of ? `Repost of @${item.repost_of}` : item.is_repost ? 'Repost' : item.is_quote ? 'Quote' : item.is_reply ? 'Reply' : 'Original post';
        const topics = item.categories.includes('promotional') ? ['Promotional'] : item.categories.filter(c => TOPICS[c]).map(c => TOPICS[c]);
        if (!topics.length && item.categories.includes('threat-intel')) topics.push('Threat intelligence');
        const collectedPart = item.collected_at ? ` · Collected ${esc(formatDate(item.collected_at))}` : '';
        return `<article class="sigma-rule-card xm-card tgm-card" data-ai-source="x_monitor" data-index="${index}">${thumb(item, index)}
            <div class="xm-body"><div class="xm-author">${avatar(item)}
                <div><strong>${esc(item.author_display_name)}</strong><span class="hd-muted">@${esc(item.author_username)}</span></div>
                ${safeUrl(item.post_url) ? `<a class="sgm-icon-btn xm-open" href="${esc(item.post_url)}" target="_blank" rel="noopener noreferrer" title="Open on X" aria-label="Open on X">${icon('open_in_new')}</a>` : ''}</div>
            <span class="tgm-time">Published ${esc(formatDate(item.published_at))}${collectedPart} · ${esc(kind)}</span>
            <div class="tgm-text">${item.display_text ? textHtml(item.display_text) : '<span class="hd-muted">No text</span>'}</div><button type="button" class="tgm-more" data-xm="more" hidden>Show more</button>
            ${quoteContextHtml(item)}
            ${item.links?.length ? `<div class="xm-links">${item.links.filter(l => safeUrl(l.url)).map(l => `<a class="tgm-link" href="${esc(l.url)}" title="${esc(l.url)}" target="_blank" rel="noopener noreferrer">${esc(l.host)} ${icon('open_in_new')}</a>`).join('')}</div>` : ''}
            ${topics.length ? `<div class="xm-topics">${topics.map(t => badge('neutral', t)).join('')}</div>` : ''}${found(item)}
            <div class="sigma-card-footer" style="margin-top:8px;">
                <span class="hd-muted" style="font-size:.74rem;">Public social post (unverified)</span>
                <button type="button" class="sigma-btn-secondary hd-small" data-xm="case" data-value="${index}">${icon('add')} Add to Case</button>
            </div></div></article>`;
    }
    function redraw(index) {
        const old = $('xm-list').querySelector(`[data-index="${index}"]`);
        old.outerHTML = card(state.data.posts[index], index);
        measure($('xm-list').querySelector(`[data-index="${index}"]`));
    }
    function openPictures(item) {
        const remote = remoteAllowed(item) ? picturesOf(item) : [];
        const sources = item.local_image ? [item.local_image, ...remote.slice(1)] : remote;
        openModal({ title: `Pictures of @${item.author_username}`, body: `<div class="xm-pictures">${sources.map(url => `<img src="${esc(url)}" alt="Picture of the post" referrerpolicy="no-referrer">`).join('')}</div>` }).classList.add('mantis-modal-wide');
    }
    async function setRemote(box) {
        if (box.checked && !await window.mantisConfirm({ title: 'Load pictures from X', message: 'Your browser will load post pictures and account pictures from X (pbs.twimg.com). X then receives your IP address. MANTIS keeps this choice in this browser.', confirmText: 'Load Pictures' })) { box.checked = false; return; }
        state.remote = box.checked;
        if (!state.remote) state.shown.clear();
        localStorage.setItem('mantis_xm_remote_pictures', state.remote ? '1' : '0');
        if (state.data) render();
    }
    async function updateLabels(button) {
        if (!await window.mantisConfirm({ title: 'Update labels', message: 'MANTIS makes a backup of the X Monitoring database. Then it extracts the indicators and categories of all stored posts again. The posts are not changed.', confirmText: 'Update Labels' })) return;
        button.disabled = true;
        try { const result = await post('labels'); notify(`${plural(result.updated, 'post')} updated.`); } catch (error) { notify(error.message); }
        load(1);
    }

    // ---- Collection ----
    function watch() {
        const box = $('xm-progress');
        const tick = async () => {
            const run = await getJson('/api/x-monitor/run').catch(() => null);
            if (run?.total) {
                box.hidden = false;
                showProgress(box, { percent: run.done / run.total * 100, label: 'Collecting posts', detail: run.username ? `@${run.username}` : '', meta: `${run.done} of ${run.total} accounts, ${plural(run.inserted || 0, 'new post')}` });
            } else if (run && !box.hidden && !state.collecting) { stopWatch(); load(); }
        };
        state.watching = setInterval(tick, 1500);
        tick();
    }
    function stopWatch() { clearInterval(state.watching); state.watching = null; $('xm-progress').hidden = true; }
    async function collect() {
        const { provider, key } = credentials(), button = $('xm-refresh');
        button.disabled = state.collecting = true;
        if (!state.watching) watch();
        try {
            const result = await post('refresh', { provider, [provider === 'x_official' ? 'x_official_key' : 'twitter_key']: key, max_accounts: 20, accounts_per_batch: 20, mode: 'monitor', range: '7d' });
            if (result.inserted) { $('xm-range').value = '7d'; $('xm-dates').hidden = true; }
            notify(result.reason || `${plural(result.checked || 0, 'account')} checked, ${plural(result.inserted || 0, 'new post')}.${result.remaining ? ` ${plural(result.remaining, 'account')} still due.` : ''}`);
            if (result.stopped) $('xm-status').open = true;
        } catch (error) { notify(error.message); } finally {
            state.collecting = button.disabled = false;
            stopWatch();
            load(1);
        }
    }

    // ---- Accounts ----
    const accountRows = () => {
        const query = state.manageQuery.toLowerCase();
        const rows = state.data.accounts.filter(a => !query || [a.username, a.display_name, ...(a.tags || []), a.notes].join(' ').toLowerCase().includes(query));
        if (!rows.length) return stateHtml('search', query ? 'No matching accounts' : 'No accounts yet', query ? 'Try another search.' : 'Add a public account above.');
        return `<div class="hd-table-wrap"><table class="hd-table"><thead><tr><th>Account</th><th>Status</th><th>Last Checked</th><th></th></tr></thead><tbody>${rows.map(a => `<tr>
            <td><strong class="hd-clip">${esc(a.display_name || a.username)}</strong><span class="hd-clip"><a class="tgm-link" href="https://x.com/${encodeURIComponent(a.username)}" target="_blank" rel="noopener noreferrer">@${esc(a.username)}</a>${a.tags?.length ? `, ${esc(a.tags.join(', '))}` : ''}</span></td>
            <td title="${esc(a.collection_error || '')}">${a.enabled ? esc(ACCOUNT_STATE[a.collection_status] || a.collection_status) : 'Paused'}</td><td>${esc(formatDate(a.last_checked_at) || 'Never')}</td>
            <td><div class="sgm-row-actions"><button type="button" class="sigma-btn-secondary hd-small" data-xa="edit" data-id="${esc(a.id)}">Edit</button>${menuHtml(
                `<button type="button" data-xa="toggle" data-id="${esc(a.id)}">${icon(a.enabled ? 'pause' : 'play_arrow')} ${a.enabled ? 'Pause' : 'Resume'}</button><button type="button" class="danger" data-xa="delete" data-id="${esc(a.id)}">${icon('delete')} Remove account</button><button type="button" class="danger" data-xa="purge" data-id="${esc(a.id)}">${icon('delete')} Remove account and posts</button>`)}</div></td></tr>`).join('')}</tbody></table></div>`;
    };
    function manage() {
        if (!state.data) return;
        state.manageQuery = '';
        const modal = openModal({ title: 'Manage accounts', body: `<form id="xa-form" class="xm-form"><input type="hidden" name="id">
                <label>Username<input name="username" class="hd-input" placeholder="@username" required autofocus></label><label>Display name <small>Optional</small><input name="display_name" class="hd-input"></label>
                <label>Tags <small>Optional, separated by commas</small><input name="tags" class="hd-input"></label><label>Check every (minutes)<input name="interval_minutes" type="number" min="15" max="1440" value="60" class="hd-input"></label>
                <label class="xm-wide">Notes <small>Optional</small><input name="notes" class="hd-input"></label>
                <div class="hd-pane-actions xm-wide"><button type="submit" class="sigma-btn-primary"><span id="xa-submit">Add account</span></button><button type="button" class="sigma-btn-secondary" data-xa="clear" hidden>Cancel editing</button><span id="xa-error" class="hd-restricted" role="alert"></span></div></form>
            <div class="tgm-toolbar"><div class="sigma-search-wrap">${icon('search')}<input type="text" id="xa-search" class="sigma-search-input" placeholder="Search accounts, tags or notes" aria-label="Search accounts"></div></div><div id="xa-list">${accountRows()}</div>` });
        modal.classList.add('mantis-modal-wide');
        const form = modal.querySelector('form'), refresh = async () => { await load(); $('xa-list').innerHTML = accountRows(); };
        const edit = account => {
            form.reset();
            for (const name of ['id', 'username', 'display_name', 'notes', 'interval_minutes']) if (account) form.elements[name].value = account[name] ?? '';
            if (!account) form.elements.id.value = '';
            form.elements.tags.value = (account?.tags || []).join(', ');
            $('xa-submit').textContent = account ? 'Save changes' : 'Add account';
            form.querySelector('[data-xa="clear"]').hidden = !account;
            $('xa-error').textContent = '';
            form.elements.username.focus();
        };
        $('xa-search').addEventListener('input', event => { state.manageQuery = event.target.value.trim(); $('xa-list').innerHTML = accountRows(); });
        form.addEventListener('submit', async event => {
            event.preventDefault();
            const body = Object.fromEntries(new FormData(form));
            const current = state.data.accounts.find(a => a.id === body.id);
            try {
                await post(body.id ? 'accounts/update' : 'accounts', { ...body, interval_minutes: Number(body.interval_minutes) || 60, enabled: current ? Boolean(current.enabled) : true });
                edit(null);
                await refresh();
            } catch (error) { $('xa-error').textContent = error.message; }
        });
        modal.addEventListener('click', async event => {
            const el = event.target.closest('[data-xa]');
            if (!el) return;
            const account = state.data.accounts.find(a => a.id === el.dataset.id), action = el.dataset.xa;
            if (action === 'clear') return edit(null);
            if (!account) return;
            if (action === 'edit') return edit(account);
            try {
                if (action === 'toggle') await post('accounts/update', { ...account, enabled: !account.enabled });
                else {
                    const purge = action === 'purge';
                    if (!await window.mantisConfirm({ title: 'Remove account', message: `Stop monitoring @${account.username}? ${purge ? 'Its stored posts are deleted too. This cannot be undone.' : 'Stored posts are kept.'}`, confirmText: 'Remove', danger: true })) return;
                    await post('accounts/delete', { id: account.id, delete_posts: purge });
                }
                await refresh();
            } catch (error) { $('xa-error').textContent = error.message; }
        });
    }

    function onClick(event) {
        const el = event.target.closest('[data-xm]');
        if (!el) return;
        const action = el.dataset.xm;
        if (action === 'refresh') collect();
        else if (action === 'manage') manage();
        else if (action === 'settings') window.openSettingsSection?.('api');
        else if (action === 'more') el.textContent = el.previousElementSibling.classList.toggle('expanded') ? 'Show less' : 'Show more';
        else if (action === 'show') { state.shown.add(state.data.posts[Number(el.dataset.value)].id); redraw(Number(el.dataset.value)); }
        else if (action === 'pictures') { if (el.querySelector('img')) openPictures(state.data.posts[Number(el.dataset.value)]); }
        else if (action === 'copy') copyText(el.dataset.value).then(ok => notify(ok ? 'Copied to clipboard.' : 'The value could not be copied.'));
        else if (action === 'ioc') {
            document.querySelector('.nav-item[data-tab="ioc-search"]')?.click();
            const input = $('ioc-input');
            if (input) { input.value = el.dataset.value; input.dispatchEvent(new Event('input', { bubbles: true })); input.focus(); }
        }
        else if (action === 'cve') {
            const cve = String(el.dataset.value || '').toUpperCase();
            if (typeof window.openVulnIntelCve === 'function') window.openVulnIntelCve(cve);
            else document.querySelector('.nav-item[data-tab="vulnerability-intel"]')?.click();
        }
        else if (action === 'cti') {
            if (typeof window.openCtiArticlesSearch === 'function') window.openCtiArticlesSearch(el.dataset.value);
            else document.querySelector('.nav-item[data-tab="cti-articles"]')?.click();
        }
        else if (action === 'case') {
            const item = state.data?.posts?.[Number(el.dataset.value)];
            if (!item || !window.CaseTools) return;
            window.CaseTools.addToCase({
                title: 'Add X post observation to case',
                open: 'evidence',
                items: [window.CaseTools.evidenceItem({
                    kind: 'observation',
                    title: `X post by @${item.author_username} (${item.source_post_id})`,
                    source: 'X Monitoring',
                    record_id: `x:${item.source_post_id}`,
                    url: safeUrl(item.post_url) ? item.post_url : '',
                    published_at: item.published_at || '',
                    collected_at: item.collected_at || new Date().toISOString(),
                    snapshot: {
                        evidence_type: 'x_monitoring_post',
                        source_post_id: item.source_post_id,
                        author_username: `@${item.author_username}`,
                        repost_of: item.repost_of ? `@${item.repost_of}` : '',
                        published_at: item.published_at || '',
                        collected_at: item.collected_at || '',
                        post_url: safeUrl(item.post_url) ? item.post_url : '',
                        content: String(item.display_text || item.text || '').slice(0, 4000),
                        defanged_indicators: {
                            domains: (item.entities?.domain || []).map(defangIoc).slice(0, 20),
                            ips: (item.entities?.ip || []).map(defangIoc).slice(0, 20),
                            hashes: (item.entities?.hash || []).slice(0, 20),
                            cves: (item.entities?.cve || []).slice(0, 20),
                        },
                        verification: 'unverified_social_claim — public social media post; a mention does not confirm malicious activity.',
                    }
                })]
            });
        }
        else if (action === 'view') { state.view = el.dataset.value; localStorage.setItem('mantis_xm_view', state.view); if (state.data) render(); }
        else if (action === 'all') { $('xm-range').value = 'all'; $('xm-dates').hidden = true; load(1); }
        else if (action === 'labels') updateLabels(el);
        else if (action === 'filters') { const box = $('xm-filters'); box.hidden = !box.hidden; el.setAttribute('aria-expanded', String(!box.hidden)); }
        else if (action === 'category') { state.category = el.dataset.value; load(1); }
        else if (action === 'reset') { ['xm-search', 'xm-account', 'xm-entity'].forEach(id => { $(id).value = ''; }); $('xm-sort').value = 'newest'; state.category = 'all'; load(1); }
    }

    // Posts on the IOC lookup page.
    window.openXMonitor = () => { build(); $('x-monitor-pane').style.display = 'block'; load(); };
})();

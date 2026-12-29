// CTI Articles: the collected article library and its feeds.
(function () {
    const { escapeHtml: esc, icon, badge, formatDate, safeUrl, openModal, stateHtml, getJson, multiSelect, menuHtml, showProgress } = window.MantisUtils;
    const $ = id => document.getElementById(id);
    const number = value => Number(value || 0).toLocaleString();
    const plural = (n, word) => `${number(n)} ${word}${Number(n) === 1 ? '' : 's'}`;
    const notify = message => window.showNotification?.(message);
    const send = (url, method = 'POST', body) => getJson(url, { method, headers: { 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });

    const state = { view: 'articles', page: 1, pageSize: 25, sources: [], total: 0, selected: null, request: 0, sourcePage: 1, syncTimer: 0 };
    const SELECTED_KEY = 'mantis_cti_sources', OLD_KEY = 'mantis_cti_recent_off';
    const isMalwareNews = s => /malware\.news/i.test(s.domain || '');

    // ---- Images: fetched through MANTIS, a few at a time, when they come into view ----
    const queue = [], images = new Map();
    let loading = 0;
    async function blobUrl(url) {
        if (!images.has(url)) images.set(url, fetch(url).then(r => r.ok ? r.blob() : null).then(b => b && URL.createObjectURL(b)).catch(() => null));
        return images.get(url);
    }
    function draw(box, source, logo) {
        if (!source || !box.isConnected) return;
        const img = document.createElement('img');
        img.alt = '';
        img.src = source;
        img.onload = () => { box.classList.toggle('is-logo', logo); box.replaceChildren(img); };
    }
    // The publisher logo stands in until the cover arrives, and stays when there is none.
    async function fill(box) {
        const { cover, logo } = box.dataset;
        let covered = false;
        if (logo) blobUrl(logo).then(url => { if (!covered) draw(box, url, true); });
        const url = cover && await blobUrl(cover);
        if (url) { covered = true; draw(box, url, false); }
    }
    function next() {
        while (loading < 3 && queue.length) {
            const box = queue.shift();
            if (!box.isConnected) continue;
            loading++;
            fill(box).finally(() => { loading--; next(); });
        }
    }
    const seen = new IntersectionObserver(entries => entries.forEach(e => { if (e.isIntersecting) { seen.unobserve(e.target); e.target.classList.contains('ca-cover') ? queue.unshift(e.target) : queue.push(e.target); next(); } }), { rootMargin: '200px' });
    const thumb = (article, cls = '') => `<div class="ca-thumb ${cls}" ${article.has_image ? `data-cover="/api/cti/article/${article.id}/image"` : ''} ${article.publisher_domain ? `data-logo="/api/cti/logo/${encodeURIComponent(article.publisher_domain)}"` : ''}>${icon('article')}</div>`;
    const watchImages = root => root.querySelectorAll('.ca-thumb').forEach(el => seen.observe(el));

    // ---- Articles ----
    const COUNTS = [['ioc_count', 'indicator']];
    function countText(article) {
        const c = article.indicator_counts || {};
        return [...COUNTS.map(([key, word]) => [article[key], word]), [c.cves, 'CVE'], [c.attack, 'technique']].filter(([n]) => n).map(([n, word]) => plural(n, word)).join(' · ');
    }
    const publisher = a => `${esc(a.source || 'Unknown publisher')}${a.via ? ` <span class="hd-muted">via ${esc(a.via)}</span>` : ''}${a.also_from?.length ? ` <span class="hd-muted">· also via ${esc(a.also_from.join(', '))}</span>` : ''}`;
    const dateText = a => a.date_known === false ? `Collected ${formatDate(String(a.published || '').slice(0, 10))}` : formatDate(String(a.published || '').slice(0, 10));
    const bookmarkBtn = (id, saved) => `<button type="button" class="sigma-btn-secondary hd-small" data-ca-bookmark="${id}" data-saved="${saved ? '1' : '0'}" aria-pressed="${saved ? 'true' : 'false'}" title="${saved ? 'Remove bookmark' : 'Save article'}">${icon(saved ? 'check' : 'add')} ${saved ? 'Saved' : 'Save'}</button>`;
    const row = a => `<article class="ca-row${a.has_image || a.publisher_domain ? '' : ' ca-row-text'}" data-ca-article="${a.id}">${a.has_image || a.publisher_domain ? thumb(a) : ''}<div class="ca-main">
        <h3><button type="button">${esc(a.title || 'Untitled')}</button></h3><p data-ai-source="cti_articles">${esc(a.excerpt || '')}</p>
        <div class="ca-meta"><span>${publisher(a)}</span><time datetime="${esc(a.published || '')}">${esc(dateText(a))}</time>${countText(a) ? `<span>${countText(a)}</span>` : ''}${a.relevance === 'other' ? badge('status', 'Not threat intelligence', 'General news or another topic') : ''}${bookmarkBtn(a.id, a.bookmarked)}</div></div></article>`;

    const selectedIds = () => (state.selected || []).flatMap(v => v.split(','));
    function sourceOptions() {
        const groups = new Map();
        for (const s of state.sources.filter(x => x.article_count > 0)) {
            const g = groups.get(s.label) || { label: s.label, ids: [], count: 0 };
            g.ids.push(s.id); g.count += s.article_count; groups.set(s.label, g);
        }
        return [...groups.values()].sort((a, b) => a.label.localeCompare(b.label)).map(g => ({ value: g.ids.sort().join(','), label: g.label, count: g.count }));
    }
    function storedSelection(options) {
        try {
            const saved = JSON.parse(localStorage.getItem(SELECTED_KEY) || 'null');
            // Feeds can be added to a group later, so a saved choice matches when it shares one feed.
            if (Array.isArray(saved)) { const ids = new Set(saved.flatMap(v => v.split(','))); return options.filter(o => o.value.split(',').some(id => ids.has(id))).map(o => o.value); }
            const off = new Set(JSON.parse(localStorage.getItem(OLD_KEY) || '[]'));
            const custom = state.sources.some(s => s.article_count > 0 && (off.has(s.id) !== isMalwareNews(s)));
            if (off.size && custom) return options.filter(o => o.value.split(',').some(id => !off.has(id))).map(o => o.value);
        } catch { /* an unreadable setting means every source */ }
        return [];
    }
    async function loadSources() {
        const data = await getJson('/api/cti/sources');
        state.sources = data.sources || [];
        state.total = data.articles_total || 0;
        const health = $('ca-health');
        if (health) {
            const parts = [];
            if (data.last_collected) parts.push(`Library updated ${esc(formatDate(data.last_collected))}`);
            if (data.failed_sources) parts.push(`<button type="button" class="tgm-more" data-ctiview="sources">${plural(data.failed_sources, 'feed')} ${data.failed_sources === 1 ? 'needs' : 'need'} attention</button>`);
            if (data.restricted_sources) parts.push(`<button type="button" class="tgm-more" data-ctiview="sources">${plural(data.restricted_sources, 'feed')} restricted by the publisher</button>`);
            health.innerHTML = parts.join(' · ');
        }
        const options = sourceOptions();
        if (state.selected === null) state.selected = storedSelection(options);
        multiSelect($('ca-sources'), { label: 'publishers', options, selected: state.selected, onChange: values => { state.selected = values; localStorage.setItem(SELECTED_KEY, JSON.stringify(values)); load(1); } });
        const category = $('ca-category'), chosen = category.value;
        const names = [...new Set(state.sources.map(s => s.display_category).filter(Boolean))].sort();
        category.innerHTML = '<option value="">All categories</option>' + names.map(n => `<option>${esc(n)}</option>`).join('');
        category.value = names.includes(chosen) ? chosen : '';
        $('ca-category-list').innerHTML = names.map(n => `<option value="${esc(n)}"></option>`).join('');
    }

    async function load(page = state.page) {
        state.page = page;
        const request = ++state.request, list = $('ca-list'), q = $('ca-search').value.trim(), malware = state.view === 'malware';
        const pinned = malware ? state.sources.filter(isMalwareNews).map(s => s.id) : selectedIds();
        const params = new URLSearchParams({
            limit: state.pageSize, offset: (page - 1) * state.pageSize, hours: $('ca-range').value,
            category: malware ? '' : $('ca-category').value, source_ids: pinned.join(','), include_other: $('ca-other').checked,
            has_iocs: $('ca-has-iocs')?.checked || false, has_cves: $('ca-has-cves')?.checked || false,
            has_attack: $('ca-has-attack')?.checked || false, saved_only: $('ca-saved')?.checked || false,
        });
        if (q) params.set('q', q); else if (!malware && !pinned.length) params.set('exclude', 'malware.news');
        if (!list.children.length) list.innerHTML = stateHtml('loading', 'Loading articles');
        try {
            const data = malware && !pinned.length ? { results: [], total: 0 } : await getJson(`/api/cti/${q ? 'search' : 'articles'}?${params}`);
            if (request !== state.request) return;
            const items = data.results || [], narrowed = q || $('ca-category').value || $('ca-range').value !== '0' || pinned.length || $('ca-has-iocs')?.checked || $('ca-has-cves')?.checked || $('ca-has-attack')?.checked || $('ca-saved')?.checked;
            $('ca-count').textContent = items.length ? `${plural(data.total, 'article')}${narrowed ? ' match' : ''}` : '';
            list.innerHTML = items.map(row).join('') || (narrowed ? stateHtml('search', 'No matching articles', 'Try other filters, or include articles on other topics.') : stateHtml('search', 'No articles yet', 'Collect articles to fill the library.'));
            watchImages(list);
            window.renderPager($('ca-pager'), { page, pageSize: state.pageSize, total: data.total, noun: 'articles', onGo: p => load(p).then(() => $('ca-view-articles').scrollIntoView({ block: 'start' })) });
        } catch (error) {
            if (request !== state.request) return;
            list.innerHTML = stateHtml('error', 'Articles could not be loaded', error.message);
            $('ca-pager').style.display = 'none';
        }
    }

    // ---- Article ----
    const GROUPS = [['hashes', 'Hashes', 'hash'], ['domains', 'Domains', 'domain'], ['ips', 'IP addresses', 'ip'], ['urls', 'URLs', 'url'], ['cves', 'CVEs', 'cve'], ['attack', 'ATT&CK techniques', 'keyword'], ['asn', 'Networks', 'infra'], ['actors', 'Threat actors', 'actor'], ['malware', 'Malware', 'malware']];
    const pivot = (value, type, text) => {
        if (type === 'cve') return `<button type="button" class="tgm-more hd-mono" data-ca-vuln="${esc(value)}" title="Open in Vulnerability Intel">${esc(text || value)}</button> <a href="#" class="pivot-link hd-muted" data-type="keyword" data-indicator="${esc(value)}" title="Search in IOC Search">IOC Search</a>`;
        if (type === 'actor') return `<button type="button" class="tgm-more" data-ca-kb="threat-actor" data-ca-val="${esc(value)}" title="Open in Threat Actors">${esc(text || value)}</button>`;
        if (type === 'malware') return `<button type="button" class="tgm-more" data-ca-kb="malware-tools" data-ca-val="${esc(value)}" title="Open in Malware & Tools">${esc(text || value)}</button>`;
        return `<a href="#" class="pivot-link tgm-link hd-mono" data-type="${esc(type)}" data-indicator="${esc(value)}" title="Look up ${esc(value)}">${esc(text || value)}</a>`;
    };
    const csvCell = value => {
        const text = String(value ?? '');
        const safe = /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;
        return `"${safe.replaceAll('"', '""')}"`;
    };
    function exportIndicators(article, format) {
        const rows = GROUPS.flatMap(([key]) => (article.indicators?.[key] || []).map(i => ({
            type: key, value: i.value || '', observed: i.observed || i.value || '',
            role: i.role || (key === 'actors' || key === 'malware' ? 'source_reported_entity' : 'indicator'),
            article_title: article.title || '', publisher: article.source || '', url: safeUrl(article.url) || '', published: article.published || '',
        })));
        if (!rows.length) { notify('No indicators to export.'); return; }
        const content = format === 'json'
            ? JSON.stringify({ article_id: article.id, title: article.title, publisher: article.source, url: safeUrl(article.url) || '', published: article.published || '', indicators: rows }, null, 2)
            : ['type,value,observed,role,article_title,publisher,url,published', ...rows.map(r => [r.type, r.value, r.observed, r.role, r.article_title, r.publisher, r.url, r.published].map(csvCell).join(','))].join('\n');
        const blob = new Blob([content], { type: format === 'json' ? 'application/json;charset=utf-8' : 'text/csv;charset=utf-8' });
        const link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.download = `cti-article-${article.id}-indicators.${format}`;
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    }
    function indicatorHtml(article) {
        const section = (title, rows) => rows.length ? `<h4 class="mantis-section">${title} (${rows.length})</h4><ul class="kb-list">${rows.join('')}</ul>` : '';
        const items = role => GROUPS.map(([key, label, type]) => section(label, (article.indicators?.[key] || []).filter(i => (i.role === 'reference') === (role === 'reference')).map(i =>
            `<li>${pivot(i.value, type, i.observed)}${i.description ? `<span class="hd-muted">${esc(i.description.slice(0, 240))}</span>` : ''}</li>`))).join('');
        const main = items('indicator'), references = items('reference');
        const hasAny = GROUPS.some(([key]) => (article.indicators?.[key] || []).length);
        return `<div class="hd-action-row"><p class="hd-muted">Found in the article text. Check a value before you block it.</p><div style="display:flex;gap:6px;flex-wrap:wrap;">${hasAny ? `<button type="button" class="sigma-btn-secondary hd-small" data-ca-export="csv">${icon('download')} Export CSV</button><button type="button" class="sigma-btn-secondary hd-small" data-ca-export="json">${icon('download')} Export JSON</button>` : ''}<button id="cti-ioc-extractor" class="sigma-btn-secondary hd-small" type="button">${icon('auto_awesome')} Review with AI</button></div></div><div id="ca-ai-iocs"></div>
            ${main || '<p>No indicators were found in this article.</p>'}${references ? `<details class="kb-technical"><summary>Links and domains used as references</summary>${references}</details>` : ''}`;
    }
    const list = (title, items) => (items || []).filter(Boolean).length ? `<h4 class="mantis-section">${title}</h4><ul class="ca-points">${items.filter(Boolean).map(i => `<li>${esc(i)}</li>`).join('')}</ul>` : '';
    const summaryHtml = d => `${d.summary ? `<p>${esc(d.summary)}</p>` : ''}${list('Key judgments', d.key_judgments || d.key_points)}${list('Timeline', d.timeline)}${list('Attack flow', d.attack_flow)}${list('Threat entities', d.threat_entities)}${list('Infrastructure', d.infrastructure)}
        ${list('Victims', d.victimology)}${list('ATT&CK', d.mitre_attack)}${list('Artifacts', d.context_artifacts)}${list('Recommended pivots', d.recommended_pivots || d.analyst_actions)}${list('Caveats', d.caveats)}<p class="hd-muted">Written by AI${d.model ? ` (${esc(d.model)})` : ''} from this article. Check it against the text.</p>`;
    const aiIocHtml = d => [['ioc', 'Likely indicators'], ['lead', 'Leads to investigate'], ['context', 'Context only']].map(([key, title]) => {
        const rows = (d.items || []).filter(i => i.classification === key);
        const type = i => (GROUPS.find(g => g[0] === i.type) || [])[2] || i.type || 'keyword';
        return rows.length ? `<h4 class="mantis-section">${title} (${rows.length})</h4><ul class="kb-list">${rows.map(i => `<li>${pivot(String(i.value || ''), type(i), i.observed || i.value)}<span class="hd-muted">${esc(i.reason || '')}</span></li>`).join('')}</ul>` : '';
    }).join('') || '<p class="hd-muted">AI found no supported indicators in this article.</p>';

    /** The article is the evidence. Its indicators, CVEs, ATT&CK IDs and source-reported entities can be added when ticked. */
    function addToCase(a, id) {
        const T = window.CaseTools, found = ['hashes', 'domains', 'ips', 'urls'].flatMap(key => (a.indicators?.[key] || []).filter(i => i.role !== 'reference')), source = a.source_label || a.source || '';
        const cves = (a.indicators?.cves || []).map(i => i.value).filter(Boolean);
        const attack = (a.indicators?.attack || []).map(i => i.value).filter(Boolean);
        const entities = [...(a.indicators?.actors || []).map(i => ({ kind: 'Threat actor', value: i.value })), ...(a.indicators?.malware || []).map(i => ({ kind: 'Malware / Tool', value: i.value }))];
        const extra = [
            ...cves.slice(0, 20).map(cve => ({ ...T.evidenceItem({ kind: 'vulnerability', title: cve, source, record_id: `${id}:cve:${cve}`, url: safeUrl(a.url) || '', published_at: a.date_known ? a.published : '', snapshot: { cve, article_id: id, article_title: a.title || '', verification: 'extracted from article text' } }), checked: false })),
            ...attack.slice(0, 20).map(tech => ({ ...T.evidenceItem({ kind: 'reference', title: `ATT&CK ${tech}`, source, record_id: `${id}:attack:${tech}`, url: safeUrl(a.url) || '', published_at: a.date_known ? a.published : '', snapshot: { technique: tech, article_id: id, article_title: a.title || '', verification: 'extracted from article text' } }), checked: false })),
            ...entities.slice(0, 20).map(ent => ({ ...T.evidenceItem({ kind: 'reference', title: `${ent.kind}: ${ent.value}`, source, record_id: `${id}:entity:${ent.kind}:${ent.value}`, url: safeUrl(a.url) || '', published_at: a.date_known ? a.published : '', snapshot: { entity_type: ent.kind, entity: ent.value, article_id: id, article_title: a.title || '', verification: 'source-reported entity mention' } }), checked: false })),
        ];
        T.addToCase({ open: 'evidence', notice: found.length || extra.length ? `Extracted indicators, CVEs, ATT&CK IDs and entity mentions come from the article text and are unverified.${found.length > 100 ? ' The first 100 indicators are listed.' : ''}` : '', items: [
            T.evidenceItem({ kind: 'article', title: a.title || 'Untitled', source, record_id: String(id), url: a.url, published_at: a.date_known ? a.published : '', collected_at: a.fetched, snapshot: { ...(a.excerpt ? { excerpt: a.excerpt.slice(0, 1000) } : {}), ...(cves.length ? { cves } : {}), ...(attack.length ? { attack } : {}) } }),
            ...found.slice(0, 100).map(i => ({ ...T.iocItem(i.value, i.description?.slice(0, 160) || 'Named in the article', { description: `Named in: ${a.title}`, references: [a.url].filter(safeUrl) }), checked: false })),
            ...extra,
        ] });
    }
    async function openArticle(id) {
        const modal = openModal({ title: 'Loading article', body: stateHtml('loading', 'Loading article') });
        modal.classList.add('mantis-modal-wide');
        const body = modal.querySelector('.mantis-modal-body');
        let a;
        try { a = await getJson(`/api/cti/article/${encodeURIComponent(id)}`); } catch (error) {
            // The retention limit can remove an article whose approved records stay. They can still be read and revoked.
            const kept = error.status === 404 ? await getJson(`/api/cti/article/${encodeURIComponent(id)}/extraction`).catch(() => null) : null;
            if (!modal.isConnected) return;
            if (kept?.source_available !== false) { body.innerHTML = stateHtml('error', 'The article could not be loaded', error.message); return; }
            modal.querySelector('h3').textContent = kept.article_title || 'Article no longer stored';
            body.innerHTML = '<div id="ca-structured-intel"></div>';
            window.CtiStructured.mount(body.firstElementChild, { id: Number(id), modal }).open();
            return;
        }
        if (!modal.isConnected) return;
        a.date_known = Boolean(a.published);
        a.published ||= a.fetched;
        modal.querySelector('h3').textContent = a.title || 'Untitled';
        modal.querySelector('.mantis-modal-box').setAttribute('aria-label', a.title || 'Article');
        const total = GROUPS.reduce((sum, [key]) => sum + (a.indicators?.[key] || []).filter(i => i.role !== 'reference').length, 0);
        body.innerHTML = `<div class="mantis-tabs sigma-nav-tabs ca-tabs" role="tablist">${[['overview', 'Overview'], ['indicators', `Indicators${total ? ` (${total})` : ''}`], ['structured', 'Structured Intelligence'], ['summary', 'AI Summary']].map(([key, label], i) =>
            `<button type="button" role="tab" class="sigma-nav-tab ${i ? '' : 'active'}" aria-selected="${!i}" data-ca-tab="${key}">${label}</button>`).join('')}</div>
            <section data-ca-pane="overview"><div class="ca-head">${a.has_image ? thumb(a, 'ca-cover') : a.publisher_domain ? thumb(a) : ''}<dl class="hd-meta-list"><dt>Publisher</dt><dd>${publisher(a)}</dd>${a.author ? `<dt>Author</dt><dd>${esc(a.author)}</dd>` : ''}<dt>${a.date_known ? 'Published' : 'Collected'}</dt><dd>${esc(formatDate(a.published))}</dd>${countText({ ...a, ioc_count: total }) ? `<dt>Extracted</dt><dd>${plural(total, 'entry').replace('entrys', 'entries')}</dd>` : ''}</dl></div>
                ${a.content_state?.note ? `<div class="hd-alert ca-text-note" role="note">${icon('info')} <span>${esc(a.content_state.note)}</span></div>` : ''}
                <div class="mantis-md ca-body" data-ai-source="cti_articles">${window.DOMPurify.sanitize(a.content_html || '') || `<p>${esc(a.excerpt || 'The article text is not stored. Open the original.')}</p>`}</div></section>
            <section data-ca-pane="indicators" hidden>${indicatorHtml(a)}</section>
            <section data-ca-pane="structured" hidden><div id="ca-structured-intel">${stateHtml('loading', 'Loading structured intelligence')}</div></section>
            <section data-ca-pane="summary" hidden><div class="hd-action-row"><p class="hd-muted">A structured summary of this article.</p><button id="cti-ai-summary" class="sigma-btn-primary hd-small" type="button">${icon('auto_awesome')} Summarize article</button></div><div id="ca-ai-summary"></div></section>`;
        body.querySelectorAll('.ca-body a[href]').forEach(link => { link.target = '_blank'; link.rel = 'noopener noreferrer'; });
        body.querySelectorAll('.ca-body img').forEach(img => { img.loading = 'lazy'; img.referrerPolicy = 'no-referrer'; img.addEventListener('error', () => img.remove()); });
        modal.querySelector('.mantis-modal-box').insertAdjacentHTML('beforeend', `<div class="sigma-modal-footer">${bookmarkBtn(id, a.bookmarked)}<button type="button" class="sigma-btn-secondary" id="ca-add-case">${icon('add')} Add to Case</button>${!safeUrl(a.url) ? '' : `<a class="sigma-btn-secondary" href="${esc(a.url)}" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} Open original article</a>`}</div>`);
        $('ca-add-case').addEventListener('click', () => addToCase(a, id));
        watchImages(body);
        window.MantisAIGate?.apply();
        const ask = async (button, target, url, render) => {
            button.disabled = true;
            target.innerHTML = stateHtml('loading', 'Reading the article');
            try { target.innerHTML = render(await send(url)); button.remove(); } catch (error) { target.innerHTML = `<div class="hd-alert error">${esc(error.message)}</div>`; button.disabled = false; window.MantisAIGate?.refresh(); }
        };
        const structured = window.CtiStructured.mount(modal.querySelector('#ca-structured-intel'), { id: Number(id), modal });

        modal.addEventListener('click', async event => {
            const tab = event.target.closest('[data-ca-tab]');
            if (tab) {
                body.querySelectorAll('[data-ca-tab]').forEach(t => { t.classList.toggle('active', t === tab); t.setAttribute('aria-selected', String(t === tab)); });
                body.querySelectorAll('[data-ca-pane]').forEach(p => { p.hidden = p.dataset.caPane !== tab.dataset.caTab; });
                body.scrollTop = 0;
                if (tab.dataset.caTab === 'structured') structured.open();
            } else if (event.target.closest('[data-ca-export]')) exportIndicators(a, event.target.closest('[data-ca-export]').dataset.caExport);
            else if (event.target.closest('[data-ca-bookmark]')) { await toggleBookmark(event.target.closest('[data-ca-bookmark]')); }
            else if (event.target.closest('[data-ca-vuln]')) { const cve = event.target.closest('[data-ca-vuln]').dataset.caVuln; modal.mantisClose(true); document.querySelector('.nav-item[data-tab="poc-index"]')?.click(); window.openPocIndexPane?.(cve); }
            else if (event.target.closest('[data-ca-kb]')) { const el = event.target.closest('[data-ca-kb]'); modal.mantisClose(true); window.KnowledgeBase?.pivot(el.dataset.caKb, el.dataset.caVal); }
            else if (event.target.closest('#cti-ai-summary')) ask(event.target.closest('button'), $('ca-ai-summary'), `/api/cti/article/${id}/ai-summary`, summaryHtml);
            else if (event.target.closest('#cti-ioc-extractor')) ask(event.target.closest('button'), $('ca-ai-iocs'), `/api/cti/article/${id}/ai-iocs`, aiIocHtml);
            else if (event.target.closest('.pivot-link')) setTimeout(() => modal.mantisClose(true));
        });
    }

    async function toggleBookmark(btn) {
        const id = btn.dataset.caBookmark, next = btn.dataset.saved !== '1';
        btn.disabled = true;
        try {
            await send(`/api/cti/article/${encodeURIComponent(id)}/bookmark`, next ? 'POST' : 'DELETE');
            document.querySelectorAll(`[data-ca-bookmark="${id}"]`).forEach(el => {
                el.dataset.saved = next ? '1' : '0';
                el.setAttribute('aria-pressed', String(next));
                el.innerHTML = `${icon(next ? 'check' : 'add')} ${next ? 'Saved' : 'Save'}`;
            });
            if ($('ca-saved')?.checked && !next) load(state.page);
        } catch (error) { notify(error.message); }
        finally { btn.disabled = false; }
    }

    // ---- Sources ----
    const STATUS = s => s.status === 'Active' ? 'valid' : /^(Error|Invalid)/.test(s.status) ? 'high' : /^(Temporary|Rate|Partial|No articles)/.test(s.status) ? 'medium' : 'status';
    const statusHtml = s => {
        const [name, reason = ''] = s.status === 'Duplicate feed' ? [s.status, 'Repeats another feed of the same site and is not polled'] : s.status === 'Skipped' ? [s.status, 'Podcasts and videos have no article text'] : s.status.split(' · ');
        return `${badge(STATUS(s), name, reason || name)}${reason ? `<span class="hd-muted ca-status-reason">${esc(reason[0].toUpperCase() + reason.slice(1))}</span>` : ''}`;
    };
    function renderSources(page = state.sourcePage) {
        state.sourcePage = page;
        const q = $('ca-source-search').value.trim().toLowerCase();
        const rows = state.sources.filter(s => !q || [s.label, s.name, s.domain, s.display_category, s.status].join(' ').toLowerCase().includes(q));
        const shown = rows.slice((page - 1) * 25, page * 25);
        $('ca-source-table').innerHTML = shown.length ? `<div class="hd-table-wrap"><table class="hd-table"><thead><tr><th>Source</th><th>Category</th><th class="hd-num">Articles</th><th>Last Collected</th><th>Status</th><th></th></tr></thead><tbody>${shown.map(s => `<tr>
            <td><strong class="hd-clip">${esc(s.label)}</strong><span class="hd-clip" title="${esc(s.feed_url || '')}">${esc(s.domain || '')}</span></td><td>${esc(s.display_category || '–')}</td><td class="hd-num">${number(s.article_count)}</td>
            <td>${esc(formatDate(s.last_success) || 'Never')}</td><td>${statusHtml(s)}</td>
            <td><div class="sgm-row-actions" data-admin-only><button type="button" class="sigma-btn-secondary hd-small" data-ca="edit" data-id="${esc(s.id)}">Edit</button>${menuHtml(`<button type="button" data-ca="toggle" data-id="${esc(s.id)}">${icon(s.enabled ? 'pause' : 'play_arrow')} ${s.enabled ? 'Disable' : 'Enable'}</button><button type="button" class="danger" data-ca="delete" data-id="${esc(s.id)}">${icon('delete')} Delete source and articles</button>`)}</div></td></tr>`).join('')}</tbody></table></div>`
            : stateHtml('search', 'No matching sources', 'Try another search.');
        window.renderPager($('ca-source-pager'), { page, pageSize: 25, total: rows.length, noun: 'sources', onGo: renderSources });
    }
    async function openSources() {
        try { await loadSources(); renderSources(); } catch (error) { $('ca-source-table').innerHTML = stateHtml('error', 'Sources could not be loaded', error.message); }
        const box = $('ca-chart');
        window.MantisCharts.loading(box);
        try {
            const d = await getJson('/api/cti/articles/daily-by-source?days=30'), rows = d.rows || [];
            const days = rows.length ? window.MantisCharts.dayRange(d.since, new Date().toISOString().slice(0, 10)) : [];
            const totals = {};
            rows.forEach(r => { totals[r.source] = (totals[r.source] || 0) + r.count; });
            const top = Object.keys(totals).sort((a, b) => totals[b] - totals[a]).slice(0, 5);
            const sum = (name, day) => rows.filter(r => r.day === day && (name ? r.source === name : !top.includes(r.source))).reduce((n, r) => n + r.count, 0);
            window.MantisCharts.bar(box, { labels: days, stacked: true, datasets: [...top.map(n => ({ label: n, data: days.map(day => sum(n, day)) })), ...(Object.keys(totals).length > 5 ? [{ label: 'Other sources', data: days.map(day => sum('', day)) }] : [])],
                emptyText: 'No dated articles in the last 30 days', emptyDetail: 'Collect articles to fill the chart.' });
        } catch (error) { window.MantisCharts.error(box, error.message); }
    }
    function editSource(source) {
        const modal = openModal({ title: source ? 'Edit source' : 'Add source', body: `<form class="xm-form"><label class="xm-wide">Feed URL<input name="feed_url" type="url" class="hd-input" value="${esc(source?.feed_url || '')}" placeholder="https://example.com/feed.xml" ${source ? '' : 'required'} autofocus></label>
            <label>Name <small>Optional</small><input name="name" class="hd-input" value="${esc(source?.name || '')}"></label><label>Category <small>Optional</small><input name="category" class="hd-input" list="ca-category-list" value="${esc(source?.display_category || '')}"></label>
            <div class="hd-pane-actions xm-wide"><button type="submit" class="sigma-btn-primary">${source ? 'Save changes' : 'Add source'}</button><span class="hd-restricted" role="alert"></span></div></form>` });
        modal.querySelector('form').addEventListener('submit', async event => {
            event.preventDefault();
            const values = Object.fromEntries(new FormData(event.target));
            try {
                if (source && !values.feed_url) delete values.feed_url;
                const result = await send(source ? `/api/cti/sources/${encodeURIComponent(source.id)}/edit` : '/api/cti/sources', 'POST', values);
                modal.mantisClose(true);
                notify(source ? 'Source updated.' : result.created ? 'Source added. Its articles arrive with the next collection.' : 'This feed is already in the list.');
                openSources();
            } catch (error) { event.target.querySelector('[role="alert"]').textContent = error.message; }
        });
    }

    // ---- Collection ----
    async function pollSync() {
        clearTimeout(state.syncTimer);
        const run = await getJson('/api/cti/sync-status').catch(() => ({}));
        $('ca-sync').disabled = Boolean(run.running);
        $('ca-progress').hidden = !run.running || state.view === 'ktip';
        if (run.running) {
            state.syncing = true;
            showProgress($('ca-progress'), { percent: run.total ? run.done / run.total * 100 : null, label: 'Collecting articles', detail: run.source || 'Preparing the feeds', meta: run.total ? `${run.done} of ${run.total} feeds, ${plural(run.new || 0, 'new article')}` : '' });
            if ($('cti-pane').style.display !== 'none') state.syncTimer = setTimeout(pollSync, 1500);
        } else if (state.syncing) {
            state.syncing = false;
            notify(`${plural(run.new || 0, 'new article')} collected.${run.failed ? ` ${plural(run.failed, 'feed')} could not be read.` : ''}`);
            state.view === 'sources' ? openSources() : loadSources().then(() => load(1));
        }
    }

    function setView(view) {
        state.view = view;
        document.querySelectorAll('[data-ctiview]').forEach(b => { const on = b.dataset.ctiview === view; b.classList.toggle('active', on); b.setAttribute('aria-pressed', String(on)); });
        const articles = view === 'articles' || view === 'malware';
        $('ca-view-articles').hidden = !articles;
        $('ca-view-sources').hidden = view !== 'sources';
        // The Kaspersky library loads on its own and never starts or waits for an article collection.
        const library = view === 'ktip';
        $('ktip-report-search').hidden = $('kr-refresh').hidden = !library;
        const enterprise = view === 'enterprise';
        $('enterprise-reports').hidden = !enterprise;
        $('ca-sync').hidden = library || enterprise;
        if (enterprise) { $('ca-progress').hidden = true; window.EnterpriseIntel.openReports(); }
        if (library) { $('ca-progress').hidden = true; window.KtipReports.open(); }
        $('ca-sources').hidden = $('ca-category').hidden = view === 'malware';
        if (view === 'malware') $('ca-list').replaceChildren();
        if (articles) load(1); else if (view === 'sources') openSources();
    }
    function bind() {
        const pane = $('cti-pane');
        if (pane.dataset.ready) return;
        pane.dataset.ready = '1';
        let timer;
        $('ca-search').addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => load(1), 350); });
        ['ca-range', 'ca-category', 'ca-other', 'ca-has-iocs', 'ca-has-cves', 'ca-has-attack', 'ca-saved'].forEach(id => $(id)?.addEventListener('change', () => load(1)));
        $('ca-source-search').addEventListener('input', () => renderSources(1));
        pane.addEventListener('click', async event => {
            const bm = event.target.closest('[data-ca-bookmark]');
            if (bm) { event.stopPropagation(); return toggleBookmark(bm); }
            const tab = event.target.closest('[data-ctiview]'), article = event.target.closest('[data-ca-article]'), action = event.target.closest('[data-ca]');
            if (tab) return setView(tab.dataset.ctiview);
            if (article) return openArticle(article.dataset.caArticle);
            if (!action) return;
            const source = state.sources.find(s => s.id === action.dataset.id);
            try {
                if (action.dataset.ca === 'sync') { state.syncing = true; await send('/api/cti/sync'); setTimeout(pollSync, 400); }
                else if (action.dataset.ca === 'add') editSource(null);
                else if (action.dataset.ca === 'edit') editSource(source);
                else if (action.dataset.ca === 'toggle') { await send(`/api/cti/sources/${encodeURIComponent(source.id)}/toggle`, 'POST', { enabled: !source.enabled }); openSources(); }
                else if (action.dataset.ca === 'delete' && await window.mantisConfirm({ title: 'Delete source', message: `Delete ${source.label} and its ${plural(source.article_count || 0, 'stored article')}? This cannot be undone.`, danger: true })) { await send(`/api/cti/sources/${encodeURIComponent(source.id)}`, 'DELETE'); openSources(); }
            } catch (error) { notify(error.message); }
        });
    }
    window.openCtiArticles = async () => {
        bind();
        $('cti-pane').style.display = 'block';
        pollSync();
        if (state.view === 'ktip') return setView('ktip');
        try { await loadSources(); } catch { /* the article list reports the problem */ }
        setView(state.view);
    };
    window.ctiSetView = view => setView(view === 'recent' ? 'articles' : view);
    window.ctiOpenArticle = openArticle;
    /** Opens the article list with a search, from any other module. */
    window.openCtiArticlesSearch = query => {
        if ($('ca-search')) $('ca-search').value = query || '';
        state.view = 'articles';
        document.querySelector('.nav-item[data-tab="cti"]')?.click();
    };
})();

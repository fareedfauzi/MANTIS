// Malicious Packages: OSV records of malicious open-source packages (local-first catalog with explicit detail view).
(function () {
    const { escapeHtml: esc, icon, formatDate, stateHtml, getJson, showProgress, openModal } = window.MantisUtils;
    const $ = id => document.getElementById(id);
    const number = value => Number(value || 0).toLocaleString();
    const safeUrl = u => /^https?:\/\//i.test(String(u || '')) ? u : '';
    const ECOSYSTEMS = {
        npm: ['npm', 'npm', '#ff6b69'], PyPI: ['PyPI', 'pypi', '#6bb9f0'], 'crates.io': ['crates.io', 'rust', '#f5bfa2'],
        RubyGems: ['RubyGems', 'rubygems', '#ff7f6e'], Go: ['Go', 'go', '#38c8ee'],
        Maven: ['Maven', 'apachemaven', '#f75d74'], NuGet: ['NuGet', 'nuget', '#4da3ff'], Packagist: ['Packagist', 'packagist', '#ffaa4d']
    };
    const state = { ecosystem: '', sort: 'modified_desc', includeWithdrawn: true, page: 1, pageSize: 25, request: 0, timer: 0, poll: 0, items: [] };

    const logo = name => { const e = ECOSYSTEMS[name]; return e ? `<span class="mp-logo" style="--eco:${e[2]};--logo:url('assets/ecosystem-logos/${e[1]}.svg')" aria-hidden="true"></span>` : icon('inventory_2'); };
    const day = value => esc(formatDate(String(value || '').slice(0, 10)) || '–');

    function build() {
        const pane = $('osv-malicious-pane');
        if (pane.dataset.ready) return;
        pane.dataset.ready = '1';
        pane.innerHTML = `<header class="page-header"><div class="page-header-main"><div class="page-header-title-row">${icon('inventory_2', 'page-header-icon')}<h1 class="page-header-title">Malicious Packages</h1></div>
                <p class="page-header-description">Source-reported malicious open-source package advisories from the local OSV catalog. Only explicitly listed versions or ranges are reported affected.</p></div></header>
            <div class="sigma-content-area">
                <div class="tgm-toolbar">
                    <div class="sigma-search-wrap">${icon('search')}<input type="text" id="mp-search" class="sigma-search-input" placeholder="Search local catalog by package, ecosystem, alias, or MAL ID" aria-label="Search malicious packages"></div>
                    <select id="mp-sort" class="hd-input" aria-label="Sort advisories" style="max-width:170px;">
                        <option value="modified_desc">Sort: Modified</option>
                        <option value="published_desc">Sort: Published</option>
                        <option value="name_asc">Sort: Package A–Z</option>
                    </select>
                    <label class="hd-muted" style="display:inline-flex;align-items:center;gap:6px;font-size:.82rem;cursor:pointer;">
                        <input type="checkbox" id="mp-show-withdrawn" checked> Show withdrawn
                    </label>
                    <button type="button" id="mp-live-lookup" class="sigma-btn-secondary hd-small" title="Explicitly query OSV.dev API for the current search term">${icon('search')} Live OSV lookup</button>
                </div>
                <div id="mp-ecosystems" class="mp-ecosystems" role="group" aria-label="Ecosystem"></div>
                <div id="mp-progress" class="hd-page-progress" hidden></div>
                <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px;">
                    <p id="mp-count" class="hd-muted" role="status" style="margin:0;"></p>
                    <p id="mp-freshness" class="hd-muted" style="margin:0;font-size:.8rem;"></p>
                </div>
                <div id="mp-table"></div>
                <div id="mp-pager" class="sigma-pagination-bar tgm-pager" style="display: none;"><span class="sigma-pagination-info"></span><div class="sigma-pagination-controls"></div></div>
            </div>`;
        $('mp-search').addEventListener('input', () => { clearTimeout(state.timer); state.timer = setTimeout(() => load(1, false), 300); });
        $('mp-sort').addEventListener('change', e => { state.sort = e.target.value; load(1, false); });
        $('mp-show-withdrawn').addEventListener('change', e => { state.includeWithdrawn = e.target.checked; load(1, false); });
        $('mp-live-lookup').addEventListener('click', () => load(1, true));
        $('mp-ecosystems').addEventListener('click', event => { const b = event.target.closest('[data-eco]'); if (b) { state.ecosystem = b.dataset.eco; load(1, false); } });
        $('mp-table').addEventListener('click', event => {
            const btn = event.target.closest('[data-mp-detail]');
            if (btn) { event.preventDefault(); openAdvisoryDetail(btn.dataset.mpDetail); }
        });
    }

    function filters(counts) {
        const known = Object.fromEntries(counts.map(c => [c.value, c.count]));
        const names = [...Object.keys(ECOSYSTEMS), ...counts.map(c => c.value).filter(v => v && !ECOSYSTEMS[v])];
        const button = (value, label, count) => `<button type="button" class="mp-eco ${state.ecosystem === value ? 'active' : ''}" aria-pressed="${state.ecosystem === value}" data-eco="${esc(value)}">${value ? logo(value) : ''}<span>${esc(label)}</span>${count ? `<small>${number(count)}</small>` : ''}</button>`;
        $('mp-ecosystems').innerHTML = button('', 'All ecosystems') + names.filter(n => known[n] || n === state.ecosystem || ECOSYSTEMS[n]).map(n => button(n, ECOSYSTEMS[n]?.[0] || n, known[n])).join('');
    }

    function row(item) {
        const color = ECOSYSTEMS[item.ecosystem]?.[2] || 'inherit';
        const versions = Array.isArray(item.versions) ? item.versions.join(', ') : String(item.versions || '');
        const extraPkgs = Number(item.affected_count || 0) > 1 ? ` <span class="sigma-badge status">+${item.affected_count - 1} more</span>` : '';
        const withdrawnBadge = item.is_withdrawn ? ' <span class="sigma-badge medium" title="This advisory was withdrawn by the source">Withdrawn</span>' : '';
        const statusNote = item.detail_status === 'not_retrieved'
            ? '<span class="hd-muted">Only the identifier is saved. Details asks OSV.dev for the advisory.</span>'
            : item.detail_status === 'stale'
                ? '<span class="hd-muted">Cached advisory (newer upstream update available).</span>'
                : '';
        return `<tr>
            <td><button type="button" class="ti-linkbtn hd-mono mp-name" data-mp-detail="${esc(item.id)}">${esc(item.name || item.id)}</button>${extraPkgs}${withdrawnBadge}
                <span class="mp-eco-name" style="color:${color}">${logo(item.ecosystem)} ${esc(ECOSYSTEMS[item.ecosystem]?.[0] || item.ecosystem)}</span></td>
            <td><p class="vi-summary">${item.finding ? esc(item.finding) : (statusNote || `<span class="hd-muted">${item.available === false ? 'Advisory details not yet retrieved.' : 'The advisory gives no further details.'}</span>`)}</p>${[item.reported_by || []].flat().some(Boolean) ? `<span class="hd-muted">Reported by ${esc([item.reported_by].flat().filter(Boolean).join(', '))}</span>` : ''}</td>
            <td><span class="hd-clip mp-versions" title="${esc(versions)}">${esc(versions || 'Not stated')}</span></td>
            <td>${day(item.published)}</td>
            <td>${day(item.modified)}</td>
            <td style="white-space:nowrap;">
                <button type="button" class="sigma-btn-secondary hd-small" data-mp-detail="${esc(item.id)}">${icon('info')} Details</button>
                <a class="mp-link" href="https://osv.dev/vulnerability/${encodeURIComponent(item.id)}" target="_blank" rel="noopener noreferrer" title="Open on OSV.dev" aria-label="Open ${esc(item.id)} on OSV.dev" style="margin-left:6px;">${icon('open_in_new')}</a>
            </td>
        </tr>`;
    }

    async function openAdvisoryDetail(vulnId, refresh = false) {
        const modal = openModal({
            title: `Advisory ${vulnId}`,
            body: stateHtml('loading', `Loading advisory ${vulnId}`),
            footer: '<button type="button" class="sigma-btn-secondary" data-modal-close>Close</button>'
        });
        try {
            const d = await getJson(`/api/osv/vuln/${encodeURIComponent(vulnId)}${refresh ? '?force=true' : ''}`);
            if (!modal.isConnected) return;
            if (!d || !d.found) {
                modal.querySelector('.mantis-modal-body').innerHTML = stateHtml('error', 'Advisory unavailable', `Could not retrieve details for ${vulnId} from local cache or OSV.`);
                return;
            }
            const affected = Array.isArray(d.affected) ? d.affected : [];
            const aliases = Array.isArray(d.aliases) ? d.aliases : [];
            const refs = Array.isArray(d.references) ? d.references.filter(r => safeUrl(r.url)) : [];
            const cveAliases = aliases.filter(a => /^(CVE-|GHSA-)/i.test(a));
            const primaryPkg = affected[0]?.name || d.id;

            const affectedHtml = affected.length ? affected.map((a, idx) => {
                const vers = Array.isArray(a.versions) ? a.versions : [];
                const rangeParts = (a.ranges || []).map(r => {
                    const evs = (r.events || []).map(e => Object.entries(e).map(([k, v]) => `${k}: ${v}`).join(', ')).join(' to ');
                    return `${r.type || 'RANGE'}${evs ? ` (${evs})` : ''}`;
                });
                const verDisplay = vers.length
                    ? `<details${vers.length <= 8 ? ' open' : ''}><summary>${number(a.versions_count || vers.length)} explicit version${(a.versions_count || vers.length) === 1 ? '' : 's'}</summary><div class="hd-mono" style="font-size:.76rem;margin-top:4px;overflow-wrap:anywhere;">${vers.slice(0, 50).map(esc).join(', ')}</div>${vers.length > 50 ? `<button type="button" class="sigma-btn-secondary hd-small" data-mp-versions="${idx}">Show next 50 versions</button>` : ''}${a.versions_truncated ? '<button type="button" class="sigma-btn-secondary hd-small" data-mp-refresh>Retrieve complete advisory from OSV</button>' : ''}</details>`
                    : '<span class="hd-muted">No explicit version list provided.</span>';
                return `<div style="border:1px solid var(--border-color,rgba(255,255,255,.1));border-radius:8px;padding:10px;margin-bottom:8px;">
                    <div><strong class="hd-mono">${esc(a.name || `Package ${idx + 1}`)}</strong> <span class="sigma-badge status">${esc(a.ecosystem || 'Unknown ecosystem')}</span></div>
                    ${a.purl ? `<div class="hd-mono hd-muted" style="font-size:.75rem;margin-top:2px;word-break:break-all;">${esc(a.purl)}</div>` : ''}
                    ${rangeParts.length ? `<div style="font-size:.8rem;margin-top:4px;"><strong>Ranges:</strong> ${rangeParts.map(esc).join('; ')}</div>` : ''}
                    <div style="margin-top:4px;font-size:.8rem;">${verDisplay}</div>
                </div>`;
            }).join('') : '<p class="hd-muted">No affected package entries recorded.</p>';

            const withdrawnBanner = d.is_withdrawn
                ? `<p class="hd-alert warning">${icon('info')} <span><strong>Withdrawn advisory (${day(d.withdrawn)}):</strong> This record was retracted by its source and should not be treated as a currently active malicious package finding.</span></p>`
                : '';

            modal.querySelector('.mantis-modal-body').innerHTML = `
                ${withdrawnBanner}
                <p class="hd-alert">${icon('info')} <span><strong>${esc(d.classification || 'Source-reported advisory')}:</strong> Reported by OSV.dev. Only explicitly listed package versions or ranges are reported affected.</span></p>
                <dl class="hd-meta-list">
                    <dt>Advisory ID</dt><dd class="hd-mono">${esc(d.id)}</dd>
                    <dt>Published</dt><dd>${day(d.published)}</dd>
                    <dt>Modified</dt><dd>${day(d.modified)}</dd>
                    ${d.withdrawn ? `<dt>Withdrawn</dt><dd>${day(d.withdrawn)}</dd>` : ''}
                    <dt>Aliases</dt><dd>${aliases.length ? aliases.map(a => `<span class="sigma-card-tag">${esc(a)}</span>`).join(' ') : '<span class="hd-muted">None</span>'}</dd>
                    <dt>Source</dt><dd>${esc(d.source || 'OSV.dev')}</dd>
                </dl>
                ${d.summary ? `<h4 style="margin:12px 0 4px;">Summary</h4><p>${esc(d.summary)}</p>` : ''}
                ${d.details ? `<h4 style="margin:12px 0 4px;">Details</h4><pre class="hd-mono" style="white-space:pre-wrap;font-size:.78rem;max-height:200px;overflow:auto;padding:8px;border-radius:6px;background:rgba(0,0,0,.25);">${esc(d.details)}</pre>` : ''}
                <h4 style="margin:12px 0 6px;">Affected Packages (${number(d.affected_total || affected.length)})</h4>
                ${affectedHtml}
                <h4 style="margin:12px 0 6px;">References</h4>
                ${refs.length ? `<ul style="margin:0 0 8px 18px;font-size:.8rem;">${refs.map(r => `<li><a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.type || 'WEB')}: ${esc(r.url)}</a></li>`).join('')}</ul>` : '<p class="hd-muted">No references recorded.</p>'}
            `;

            modal.querySelectorAll('[data-mp-versions]').forEach(button => {
                const versions = affected[Number(button.dataset.mpVersions)].versions;
                let shown = 50;
                button.addEventListener('click', () => {
                    const page = versions.slice(shown, shown + 50);
                    button.previousElementSibling.append(document.createTextNode(', ' + page.join(', ')));
                    shown += page.length;
                    if (shown === versions.length) button.remove();
                });
            });
            modal.querySelectorAll('[data-mp-refresh]').forEach(button => button.addEventListener('click', () => {
                modal.mantisClose?.(true);
                openAdvisoryDetail(vulnId, true);
            }));
            const footer = modal.querySelector('.sigma-modal-footer');
            footer.innerHTML = `
                <button type="button" class="sigma-btn-primary hd-small" data-mp-case>${icon('add')} Add to Case</button>
                <button type="button" class="sigma-btn-secondary hd-small" data-mp-cti="${esc(primaryPkg)}">${icon('article')} Search CTI Articles</button>
                <button type="button" class="sigma-btn-secondary hd-small" data-mp-kb="${esc(primaryPkg)}">${icon('bug_report')} Search Malware &amp; Tools</button>
                ${cveAliases.length ? `<button type="button" class="sigma-btn-secondary hd-small" data-mp-cve="${esc(cveAliases[0])}">${icon('shield')} ${esc(cveAliases[0])}</button>` : ''}
                <a class="sigma-btn-secondary hd-small" href="https://osv.dev/vulnerability/${encodeURIComponent(d.id)}" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} OSV.dev</a>
                <button type="button" class="sigma-btn-secondary hd-small" data-modal-close>Close</button>
            `;
            footer.querySelector('[data-mp-case]')?.addEventListener('click', () => {
                if (!window.CaseTools) return;
                window.CaseTools.addToCase({
                    title: 'Add advisory to case',
                    open: 'evidence',
                    onOpen: () => modal.mantisClose?.(true),
                    items: [window.CaseTools.evidenceItem({
                        kind: 'observation',
                        title: `${d.id}: ${primaryPkg}`,
                        source: 'OSV Malicious Packages',
                        record_id: `osv:${d.id}`,
                        url: `https://osv.dev/vulnerability/${encodeURIComponent(d.id)}`,
                        published_at: d.published || d.modified || '',
                        snapshot: {
                            evidence_type: 'osv_malicious_package',
                            advisory_id: d.id,
                            classification: d.classification || 'Source-reported malicious package advisory',
                            is_withdrawn: Boolean(d.is_withdrawn),
                            withdrawn: d.withdrawn || '',
                            aliases,
                            summary: d.summary || '',
                            affected_packages: affected.slice(0, 10).map(a => ({ name: a.name, ecosystem: a.ecosystem, purl: a.purl, versions_count: a.versions_count, versions: (a.versions || []).slice(0, 10) })),
                            published: d.published || '',
                            modified: d.modified || '',
                            verification: 'Source-reported OSV advisory; verify package version and environment exposure independently.'
                        }
                    })]
                });
            });
            footer.querySelector('[data-mp-cti]')?.addEventListener('click', e => {
                const q = e.currentTarget.dataset.mpCti;
                modal.mantisClose?.(true);
                if (typeof window.openCtiArticlesSearch === 'function') window.openCtiArticlesSearch(q);
                else document.querySelector('.nav-item[data-tab="cti"]')?.click();
            });
            footer.querySelector('[data-mp-kb]')?.addEventListener('click', e => {
                const q = e.currentTarget.dataset.mpKb;
                modal.mantisClose?.(true);
                if (typeof window.openKnowledgeBaseSearch === 'function') window.openKnowledgeBaseSearch('malware-tools', q);
                else document.querySelector('.nav-item[data-tab="mwtools"]')?.click();
            });
            footer.querySelector('[data-mp-cve]')?.addEventListener('click', e => {
                const cve = e.currentTarget.dataset.mpCve;
                modal.mantisClose?.(true);
                if (typeof window.openVulnIntelCve === 'function') window.openVulnIntelCve(cve);
                else document.querySelector('.nav-item[data-tab="poc-index"]')?.click();
            });
        } catch (err) {
            if (!modal.isConnected) return;
            modal.querySelector('.mantis-modal-body').innerHTML = stateHtml('error', 'Failed to load advisory', err.message || String(err));
        }
    }

    async function load(page = state.page, liveLookup = false) {
        state.page = page;
        clearTimeout(state.poll);
        const request = ++state.request, box = $('mp-table'), q = $('mp-search').value.trim();
        if (!box.children.length) box.innerHTML = stateHtml('loading', 'Loading malicious packages');
        box.classList.add('is-loading');
        try {
            const params = new URLSearchParams({
                q,
                ecosystem: state.ecosystem,
                limit: state.pageSize,
                offset: (page - 1) * state.pageSize,
                sort: state.sort,
                include_withdrawn: String(state.includeWithdrawn),
                live_lookup: String(Boolean(liveLookup)),
            });
            const data = await getJson(`/api/osv/malicious-packages?${params}`);
            if (request !== state.request) return;
            state.items = data.items || [];
            filters(data.ecosystems || []);
            const index = data.index || {}, building = index.running && !data.indexed;
            $('mp-progress').hidden = !building;
            if (building) {
                showProgress($('mp-progress'), { percent: index.total ? index.done / index.total * 100 : null, label: 'Building the package index', detail: 'This happens once a day and takes a few minutes the first time.' });
                state.poll = setTimeout(() => { if ($('osv-malicious-pane').style.display !== 'none') load(page, false); }, 3000);
            }
            const from = (page - 1) * state.pageSize;
            $('mp-count').textContent = state.items.length
                ? `Showing ${number(from + 1)} to ${number(from + state.items.length)} of ${number(data.total)}${q || state.ecosystem ? ' matching advisories' : ' advisories'}${data.total !== data.indexed ? ` (${number(data.indexed)} in local index)` : ''}`
                : '';
            const modeLabel = data.search_mode === 'live' ? 'Live OSV query' : 'Local catalog search';
            $('mp-freshness').textContent = `${modeLabel}${data.updated_at ? ` · Catalog updated ${data.updated_at}` : ' · Catalog update timestamp not recorded'}`;
            box.innerHTML = state.items.length
                ? `<div class="hd-table-wrap"><table class="hd-table mp-table"><colgroup><col><col><col><col><col><col></colgroup><thead><tr><th>Package</th><th>Finding</th><th>Affected Versions</th><th>Published</th><th>Modified</th><th>Advisory</th></tr></thead><tbody>${state.items.map(row).join('')}</tbody></table></div>`
                : building ? '' : q || state.ecosystem
                    ? stateHtml('search', 'No matching local advisories', 'Search ran against the local OSV catalog. Use "Live OSV lookup" for an explicit upstream query. A package not listed is not proven safe.')
                    : stateHtml('error', 'No local package index available', 'OSV index has not been downloaded yet.');
            window.renderPager($('mp-pager'), { page, pageSize: state.pageSize, total: data.total, noun: 'advisories', onGo: next => load(next, false).then(() => box.scrollIntoView({ block: 'start' })) });
        } catch (error) {
            if (request !== state.request) return;
            box.innerHTML = stateHtml('error', 'Malicious packages could not be loaded', error.message);
            $('mp-pager').style.display = 'none';
        } finally { if (request === state.request) box.classList.remove('is-loading'); }
    }

    window.openOsvMaliciousPane = () => { build(); $('osv-malicious-pane').style.display = 'block'; load(1, false); };
})();

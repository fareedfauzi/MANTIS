/**
 * Infra History: the investigations that Infra Search saved for this analyst on the server.
 * The list and the results stay in memory only. Nothing is written to the storage of the browser.
 */
(() => {
    'use strict';
    const { escapeHtml: esc, defangIoc, icon, badge, stateHtml, menuHtml, copyText } = window.MantisUtils;
    const $ = id => document.getElementById(id);
    const TYPES = { ip: 'IP address', domain: 'Domain', cidr: 'CIDR', asn: 'ASN', keyword: 'Text or query' };
    // How the run ended, with the names of IOC Lookup History. What the sources answered is its own fact and stands under Result.
    const STATUS = { running: 'running', complete: 'done', failed: 'error', cancelled: 'cancelled' };
    const OUTCOME = { partial: 'some sources failed', empty: 'no records', restricted: 'all sources refused', failed: 'no source answered' };
    const page = { q: '', type: '', saved: '', page: 1, size: 25, items: [], request: 0, active: false };
    const api = (path = '', options) => window.InfraInvestigations.api(`/api/infra-hunts/investigations${path}`, options);
    const shown = row => ['ip', 'domain', 'cidr'].includes(row.seed_type) ? defangIoc(row.seed) : row.seed;
    const plural = (n, word) => `${n.toLocaleString()} ${n === 1 ? word : `${word}s`}`;
    let timer = 0;

    function frame() {
        const options = (map, value) => Object.entries(map).map(([key, label]) => `<option value="${key}"${key === value ? ' selected' : ''}>${label}</option>`).join('');
        $('infra-investigations').innerHTML = `<div class="tgm-toolbar"><div class="sigma-search-wrap">${icon('search')}<input type="text" class="sigma-search-input" data-ihx-field="q" value="${esc(page.q)}" placeholder="Search seed, title or notes" aria-label="Search investigations"></div>
            <select class="sigma-filter-select" data-ihx-field="saved" aria-label="Investigations">${options({ '': 'All investigations', saved: 'Saved with a title' }, page.saved)}</select>
            <select class="sigma-filter-select" data-ihx-field="type" aria-label="Seed type">${options({ '': 'All seed types', ...TYPES }, page.type)}</select></div>
            <div id="infra-investigations-list" aria-live="polite"></div>
            <div class="sigma-pagination-bar tgm-pager" id="infra-investigations-pager" style="display: none;"><span class="sigma-pagination-info"></span><div class="sigma-pagination-controls"></div></div>
            <p class="hd-muted infra-older" id="infra-investigations-older" hidden></p>`;
    }
    function timingCell(r) {
        const fmt = value => value ? window.MantisUtils.formatDate(value) : 'Not recorded';
        const latest = r.latest_stage_at || r.started_at;
        const initial = r.initial_started_at;
        const parts = [`<span>${esc(fmt(latest))}</span>`];
        if (initial && latest && initial !== latest) {
            parts.push(`<small class="hd-muted">Initial: ${esc(fmt(initial))}</small>`);
        }
        if (r.saved_at) {
            parts.push(`<small class="hd-muted">Saved: ${esc(fmt(r.saved_at))}</small>`);
        }
        return parts.join('');
    }
    function row(r) {
        const [label, tone] = window.IocHistory.STATUS[STATUS[r.run_status] || 'unknown'], outcome = OUTCOME[r.status] || '';
        const act = (name, symbol, title) => `<button type="button" class="sgm-icon-btn" data-ihx="${name}" title="${title}" aria-label="${title}: ${esc(r.title || shown(r))}">${icon(symbol)}</button>`;
        const narrowMeta = `${TYPES[r.seed_type] || 'Unknown'}${typeof r.observations === 'number' ? ` · ${plural(r.observations, 'obs')}` : ''}${r.withheld ? ` · ${r.withheld} withheld` : ''}${outcome ? ` · ${outcome}` : ''}`;
        return `<tr data-investigation="${r.id}"><td><button type="button" class="ti-linkbtn ih-value${r.title ? '' : ' hd-mono'}" data-ihx="open">${esc(r.title || shown(r))}</button>${r.title && r.title !== r.seed ? `<small class="hd-muted hd-mono">${esc(shown(r))}</small>` : ''}<small class="hd-muted ih-narrow-meta">${esc(narrowMeta)}</small>${r.notes ? `<small class="hd-muted infra-note-line" title="${esc(r.notes)}">${esc(r.notes)}</small>` : ''}</td>
            <td class="ih-col-type">${esc(TYPES[r.seed_type] || 'Unknown')}</td><td class="ih-col-sources">${typeof r.observations === 'number' ? plural(r.observations, 'observation') : 'Not recorded'}<small class="hd-muted">${typeof r.related_hosts === 'number' ? plural(r.related_hosts, 'related host') : r.stage === 'lookup' ? 'Related hosts not searched' : ''}${r.withheld ? `, ${r.withheld.toLocaleString()} ${r.withheld === 1 ? 'record' : 'records'} not saved` : ''}</small>${outcome ? `<small class="hd-muted">${outcome[0].toUpperCase()}${outcome.slice(1)}</small>` : ''}</td>
            <td>${badge(tone, label)}${r.saved_at ? ` ${badge('valid', 'Saved')}` : ''}</td><td class="ih-sources">${timingCell(r)}</td>
            <td><div class="sgm-row-actions">${act('open', 'visibility', 'Open Investigation')}${menuHtml(`<button type="button" data-ihx="edit">${icon('edit')} ${r.saved_at ? 'Edit Title and Notes' : 'Save with a Title'}</button><button type="button" data-ihx="copy">${icon('content_copy')} Copy Seed</button><button type="button" class="danger" data-ihx="delete">${icon('delete')} Delete Investigation</button>`)}</div></td></tr>`;
    }
    async function load() {
        const request = ++page.request, box = $('infra-investigations-list'), bar = $('infra-investigations-pager');
        if (!page.items.length) box.innerHTML = stateHtml('loading', 'Loading investigations');
        try {
            const data = await api(`?${new URLSearchParams({ q: page.q, type: page.type, saved: page.saved ? 'true' : 'false', limit: page.size, offset: (page.page - 1) * page.size })}`);
            if (request !== page.request) return;
            const last = Math.max(1, Math.ceil(data.total / page.size));
            if (page.page > last) { page.page = last; return load(); }
            page.items = data.items;
            box.innerHTML = data.items.length ? `<div class="hd-table-wrap"><table class="hd-table ih-table"><thead><tr><th>Investigation</th><th class="ih-col-type">Seed type</th><th class="ih-col-sources">Result</th><th>Status</th><th>Latest Stage / Saved</th><th>Actions</th></tr></thead><tbody>${data.items.map(row).join('')}</tbody></table></div>`
                : data.all ? stateHtml('search', 'No investigation matches', 'Change or clear the filters.') : stateHtml('empty', 'No investigations yet', 'Every lookup in Infra Search appears here, also without a search for related hosts. Only you can open yours.');
            $('infra-investigations-older').hidden = !data.older_runs;
            $('infra-investigations-older').textContent = data.older_runs ? `${data.older_runs === 1 ? '1 search of an older version is' : `${data.older_runs.toLocaleString()} searches of older versions are`} kept in the database but cannot be opened, because original provider answers can be part of it.` : '';
            if (!data.total) { bar.style.display = 'none'; return; }
            window.renderPager(bar, { page: page.page, pageSize: page.size, total: data.total, noun: 'investigations', onGo: to => { page.page = to; load(); } });
        } catch (error) {
            if (request !== page.request) return;
            page.items = [];
            box.innerHTML = stateHtml('error', 'The investigations could not be loaded', error.message, `<button type="button" class="sigma-btn-secondary" data-ihx="retry">${icon('refresh')} Try Again</button>`);
            bar.style.display = 'none';
        }
    }
    async function act(name, item) {
        if (name === 'open') {
            document.querySelector('.nav-item[data-tab="infra"]').click();
            return window.InfraInvestigations.restore(item.id);
        }
        if (name === 'copy') { await copyText(item.seed); return window.showNotification('Seed copied.'); }
        if (name === 'edit') return window.InfraInvestigations.edit({ ...item, missing: item.withheld || 0 }, load);
        if (!await window.mantisConfirm({ title: 'Delete Investigation', message: `Delete ${item.title || shown(item)}? Evidence that was added to cases stays there.`, confirmText: 'Delete', danger: true })) return;
        try {
            await api(`/${item.id}`, { method: 'DELETE' });
            window.showNotification('Investigation deleted.', 'success');
        } catch (error) { window.showNotification(error.message, 'error'); }
        load();
    }

    function reset() {
        page.request += 1;
        Object.assign(page, { q: '', type: '', saved: '', page: 1, items: [] });
        $('infra-investigations').innerHTML = '';
        if (page.active) { frame(); load(); }
    }
    window.InfraHistory = {
        show(active) {
            page.active = active;
            $('infra-investigations').hidden = !active;
            if (!active) return;
            frame();
            load();
        } };
    const box = $('infra-investigations');
    box.addEventListener('click', event => {
        const name = event.target.closest('[data-ihx]')?.dataset.ihx, id = Number(event.target.closest('[data-investigation]')?.dataset.investigation), item = page.items.find(r => r.id === id);
        if (name === 'retry') load();
        else if (name && item) act(name, item);
    });
    box.addEventListener('input', event => {
        const field = event.target.dataset.ihxField;
        if (!field) return;
        page[field] = event.target.value;
        page.page = 1;
        clearTimeout(timer);
        timer = setTimeout(load, field === 'q' ? 250 : 0);
    });
    document.addEventListener('mantis:user-changed', reset);
})();

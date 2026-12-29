// IOC Lookup History: saved lookups in this browser (IndexedDB) and the history page.
// The database is unchanged. A small index in localStorage lets the page list lookups without reading their results.
(() => {
    'use strict';
    const U = window.MantisUtils, { escapeHtml: esc, icon, badge, stateHtml, menuHtml, copyText } = U;
    const TYPES = { hash: 'Hash', domain: 'Domain', ip: 'IP', url: 'URL', keyword: 'Keyword' };
    const KEEP = 50; // newest lookups kept for each type
    const INDEX_KEY = 'mantis_ioc_history_index_2'; // 2: the status says how a lookup ended
    try { localStorage.removeItem('mantis_ioc_history_index'); } catch { /* no storage */ }
    const live = new Map(); // entries of lookups that this page started

    // ---- Storage ----
    let opening = null;
    const database = () => opening ||= new Promise((resolve, reject) => {
        const request = indexedDB.open('MantisHistoryDB', 1);
        request.onerror = () => { opening = null; reject(request.error); };
        request.onsuccess = () => { request.result.onclose = () => { opening = null; }; resolve(request.result); };
        request.onupgradeneeded = () => {
            if (request.result.objectStoreNames.contains('history')) return;
            const store = request.result.createObjectStore('history', { keyPath: 'id', autoIncrement: true });
            store.createIndex('type', 'type', { unique: false });
            store.createIndex('t', 't', { unique: false });
        };
    });
    /** Runs `work(store)` in one transaction and resolves with what it left in `out.value`. */
    async function transact(mode, work) {
        const db = await database();
        return new Promise((resolve, reject) => {
            const tx = db.transaction('history', mode), out = {};
            tx.oncomplete = () => resolve(out.value);
            tx.onabort = tx.onerror = () => reject(tx.error || new Error('The history could not be accessed.'));
            work(tx.objectStore('history'), out);
        });
    }

    let memory = {};
    const readIndex = () => { try { return JSON.parse(localStorage.getItem(INDEX_KEY)) || {}; } catch { return memory; } };
    function writeIndex(index) {
        memory = index;
        try { localStorage.setItem(INDEX_KEY, JSON.stringify(index)); } catch { localStorage.removeItem(INDEX_KEY); }
    }
    /**
     * The account of this browser on a Team Server, "local" on a workstation. auth.js sets it for the provider keys.
     * Note: Browser-local IndexedDB ownership filtering reduces cross-account UI leakage on a shared browser profile,
     * but is NOT equivalent to server-enforced isolation because the browser profile holder can inspect IndexedDB directly.
     */
    const owner = () => localStorage.getItem('mantis_keys_owner') || 'local';
    const isServerAccount = acc => Boolean(acc) && acc !== 'local';
    /**
     * In Team Server mode, ownerless legacy records are withheld (preserved non-destructively, never auto-assigned,
     * never deleted or pruned by Team Server accounts). In workstation mode ("local"), legacy records remain readable.
     */
    const mineFor = (record, acc = owner()) => {
        if (!record) return false;
        if (isServerAccount(acc)) return record.owner === acc;
        return !record.owner || record.owner === 'local';
    };
    const mine = record => mineFor(record, owner());
    const entryOf = record => ({ t: record.t, type: record.type, q: String(record.q ?? ''), s: window.IocSearch.summarize(record.lookup), ...(record.owner ? { owner: record.owner } : {}) });

    /** All lookups, newest first, without their results. Only a record that is not in the index yet is read. */
    async function list(everybody = false) {
        const account = owner();
        const known = readIndex(), index = {};
        await transact('readonly', store => {
            const missing = [];
            store.index('t').openKeyCursor().onsuccess = event => {
                const cursor = event.target.result;
                if (cursor) {
                    const entry = known[cursor.primaryKey];
                    if (entry?.t === cursor.key) index[cursor.primaryKey] = entry; else missing.push(cursor.primaryKey);
                    cursor.continue();
                    return;
                }
                const next = () => {  // one at a time, because a record can be several MB
                    if (!missing.length) return;
                    store.get(missing.pop()).onsuccess = found => { const record = found.target.result; if (record) index[record.id] = entryOf(record); next(); };
                };
                next();
            };
        });
        writeIndex(index);
        return Object.entries(index).map(([id, entry]) => ({ id: Number(id), ...entry })).filter(entry => everybody || mineFor(entry, account)).sort((a, b) => b.t - a.t || b.id - a.id);
    }

    /** Records of commercial providers stay out of the browser storage, where a later change of the license could not reach them. */
    function withoutRestricted(value) {
        if (Array.isArray(value)) return value.map(withoutRestricted);
        if (!value || typeof value !== 'object') return value;
        if (value._restrictions) return { lookup_status: 'withheld', not_saved: true, payload_availability: 'withheld', note: 'The license of this provider does not allow saving its records in the history. Search again to see them.' };
        return Object.fromEntries(Object.entries(value).map(([name, entry]) => [name, withoutRestricted(entry)]));
    }

    /** Every lookup is its own entry. Its assessment, relations and retried sources are added to that entry later. */
    async function save(type, q, results) {
        if (!Object.hasOwn(TYPES, type) && type !== 'infra') return;
        const data = withoutRestricted(JSON.parse(JSON.stringify(results))), run = window.IocSearch.runOf(results), lookup = window.IocSearch.metaFor(results);
        if (data.pulsedive) data.pulsedive = window.IocPulsedive.forHistory(data.pulsedive);
        const fresh = !run || run.fresh, account = owner(), turn = run ? run.saveTurn = (run.saveTurn || 0) + 1 : 0;
        if (run) run.fresh = false;
        const t = lookup?.collected_at || Date.now();
        let saved = null;
        try {
            // The limit counts only the lookups owned by this account; other accounts and ownerless legacy rows are never pruned.
            const ownedIds = new Set((await list(true)).filter(entry => mineFor(entry, account)).map(entry => entry.id));
            if (owner() !== account) return;
            await transact('readwrite', store => {
                const keep = record => { saved = record; };
                // A first request makes this wait for an earlier save of the same lookup, which sets historyId.
                store.count().onsuccess = () => {
                    if (owner() !== account || (run && run.saveTurn !== turn)) return; // a later save of this lookup has the newer state
                    const add = () => {
                        const record = { type, q, t, data, lookup, owner: account };
                        store.add(record).onsuccess = event => {
                            record.id = event.target.result;
                            if (run) { run.historyId = record.id; live.set(record.id, run); }
                            ownedIds.add(record.id);
                            keep(record);
                            store.index('type').getAllKeys(IDBKeyRange.only(type)).onsuccess = keys => {
                                const toPrune = keys.target.result.filter(id => ownedIds.has(id)).slice(0, -KEEP);
                                toPrune.forEach(id => {
                                    store.get(id).onsuccess = ev => { if (mineFor(ev.target.result, account)) store.delete(id); };
                                });
                            };
                        };
                    };
                    if (run?.historyId) {
                        store.get(run.historyId).onsuccess = event => {
                            const old = event.target.result;
                            // Results opened from the history keep their original time and statistics, and must belong to this account.
                            if (old && mineFor(old, account)) { const record = { ...old, data, ...(run.restoredAt ? {} : { t, lookup }) }; store.put(record); keep(record); }
                            else if (!old && fresh && !run.restoredAt) add(); // otherwise the analyst has deleted the entry
                        };
                    } else if (!run?.restoredAt) add();
                };
            });
        } catch (error) {
            window.showNotification?.('This lookup could not be saved to the history. The browser storage may be full.');
            throw error;
        }
        if (saved) writeIndex({ ...readIndex(), [saved.id]: entryOf(saved) });
        if (page.view && visible()) refresh();
    }
    const read = (id, expectedAccount = owner()) => transact('readonly', (store, out) => {
        store.get(id).onsuccess = event => {
            const rec = event.target.result;
            if (rec && owner() === expectedAccount && mineFor(rec, expectedAccount)) out.value = rec;
        };
    });
    const remove = (id, expectedAccount = owner()) => transact('readwrite', (store, out) => {
        store.get(id).onsuccess = event => {
            const rec = event.target.result;
            if (rec && owner() === expectedAccount && mineFor(rec, expectedAccount)) {
                store.delete(id);
                out.value = true;
            } else {
                out.value = false;
            }
        };
    });
    const clear = async (types, expectedAccount = owner()) => {
        if (owner() !== expectedAccount) return false;
        const ids = (await list()).filter(entry => mineFor(entry, expectedAccount) && types.includes(entry.type)).map(entry => entry.id);
        if (owner() !== expectedAccount) return false;
        await transact('readwrite', store => {
            ids.forEach(id => {
                store.get(id).onsuccess = event => {
                    const rec = event.target.result;
                    if (rec && owner() === expectedAccount && mineFor(rec, expectedAccount)) store.delete(id);
                };
            });
        });
        return true;
    };

    // ---- Filters ----
    const STATUS = {
        running: ['In Progress', 'low', 'The lookup is still running'],
        done: ['Done', 'valid', 'The lookup finished. Single sources can still have failed, see Sources.'],
        error: ['Error', 'critical', 'An error in MANTIS stopped the lookup'],
        cancelled: ['Cancelled', 'neutral', 'Stopped before every source answered'],
        unknown: ['Unknown', 'neutral hd-muted', 'MANTIS has no record of how this lookup ended']
    };
    const RANGES = { '': 'Any date', 1: 'Today', 7: 'Last 7 days', 30: 'Last 30 days', custom: 'Custom range' };
    const blank = () => ({ type: 'all', q: '', status: '', range: '', from: '', to: '', sort: 'newest', page: 1, size: 25 });
    /** A lookup whose page was closed stays "running" in the storage. Nobody recorded how it ended. */
    const statusOf = entry => {
        const status = entry.s?.status;
        return !Object.hasOwn(STATUS, status || '') || (status === 'running' && live.get(entry.id)?.state !== 'running') ? 'unknown' : status;
    };
    /** Refanged, so that 192[.]0 and hxxp:// find the stored value. */
    const plain = text => String(text).toLowerCase().trim().replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]/g, '.').replace(/\[:\]/g, ':').replace(/^hxxp/, 'http');
    function select(entries, f, now = new Date()) {
        const midnight = back => new Date(now.getFullYear(), now.getMonth(), now.getDate() - back).getTime();
        const day = (text, next) => { const [y, m, d] = text.split('-').map(Number); return new Date(y, m - 1, d + next).getTime(); };
        const from = f.range === 'custom' ? (f.from ? day(f.from, 0) : 0) : f.range ? midnight(Number(f.range) - 1) : 0;
        const to = f.range === 'custom' && f.to ? day(f.to, 1) : Infinity;
        const words = plain(f.q);
        const rows = entries.filter(e => (f.type === 'all' || e.type === f.type) && (!words || plain(e.q).includes(words)) && (!f.status || statusOf(e) === f.status) && e.t >= from && e.t < to);
        return f.sort === 'oldest' ? rows.reverse() : rows;
    }

    // ---- Page ----
    const $ = id => document.getElementById(id), hooks = {};
    const page = { view: '', views: {}, entries: [], request: 0 };
    const hideList = hidden => { for (const part of [$('history-filters'), $('history-grid'), $('btn-clear-history').parentElement]) part.hidden = hidden; };
    const visible = () => $('history-pane').style.display !== 'none';
    const state = () => page.views[page.view] ||= blank();
    const inView = entry => page.view === 'infra-history' ? entry.type === 'infra' : Object.hasOwn(TYPES, entry.type);
    const filtered = f => !!(f.q || f.status || f.range);
    const typeName = type => TYPES[type] || 'Infrastructure';

    function open(view) {
        const changed = page.view !== view;
        page.view = view;
        window.InfraHistory?.show(view === 'infra-history');
        const f = state(), options = (map, value) => Object.entries(map).map(([key, label]) => `<option value="${key}"${String(value) === key ? ' selected' : ''}>${Array.isArray(label) ? label[0] : label}</option>`).join('');
        $('history-pane').setAttribute('aria-label', view === 'infra-history' ? 'Infra History' : 'IOC Lookup History');
        $('history-subtabs').hidden = view === 'infra-history';
        $('history-filters').innerHTML = `<div class="sigma-search-wrap">${icon('search')}<input type="text" class="sigma-search-input" data-field="q" value="${esc(f.q)}" placeholder="Search indicator" aria-label="Search indicator"></div>
            <select class="sigma-filter-select" data-field="range" aria-label="Date range">${options(RANGES, f.range)}</select>
            <span class="ih-dates"${f.range === 'custom' ? '' : ' hidden'}><input type="date" class="hd-input" data-field="from" value="${f.from}" aria-label="From date"><span>to</span><input type="date" class="hd-input" data-field="to" value="${f.to}" aria-label="To date"></span>
            <select class="sigma-filter-select" data-field="status" aria-label="Status">${options({ '': 'All statuses', ...STATUS }, f.status)}</select>
            <select class="sigma-filter-select" data-field="sort" aria-label="Sort by">${options({ newest: 'Newest first', oldest: 'Oldest first' }, f.sort)}</select>
            <button type="button" class="sigma-btn-secondary" data-ih="reset" hidden>${icon('close')} Clear Filters</button>`;
        if (changed) { $('history-older').hidden = true; hideList(view === 'infra-history'); page.entries = []; $('history-grid').innerHTML = stateHtml('loading', 'Loading lookups'); $('history-pager').style.display = 'none'; }
        else draw();
        refresh();
    }
    async function refresh() {
        const request = ++page.request;
        try {
            const entries = (await list()).filter(inView);
            if (request !== page.request) return;
            page.entries = entries;
            draw();
        } catch (error) {
            if (request !== page.request) return;
            console.error('Lookup history could not be read:', error);
            $('history-grid').hidden = false;
            $('history-grid').innerHTML = stateHtml('error', 'The lookup history could not be loaded', 'The browser did not give access to its storage.', `<button type="button" class="sigma-btn-secondary" data-ih="retry">${icon('refresh')} Try Again</button>`);
            $('history-pager').style.display = 'none';
        }
    }
    /** The entry made at the start of a lookup has no counts yet. */
    const uncounted = s => s?.status === 'running' && !s.queried;
    function sourcesCell(e) {
        const s = e.s;
        if (uncounted(s)) return `<span class="hd-muted">${statusOf(e) === 'running' ? 'Collecting' : 'Not recorded'}</span>`;
        if (!s) return '<span class="hd-muted" title="Saved before MANTIS recorded collection details">Not recorded</span>';
        const chosen = s.selected === null ? '' : `${s.selected} selected, ${s.eligible} eligible. `;
        return `<span title="${esc(`${chosen}Queried: ${s.names.join(', ') || 'none'}`)}">${s.answered} of ${s.queried} completed</span><small class="hd-muted">${s.results} with results${s.failed ? `, ${s.failed} failed` : ''}</small>`;
    }
    const previousFor = entry => page.entries.find(other => other.id !== entry.id && other.type === entry.type && plain(other.q) === plain(entry.q) && (other.t < entry.t || (other.t === entry.t && other.id < entry.id)));
    const row = e => {
        const [label, tone, hint] = STATUS[statusOf(e)], act = (name, glyph, title) => `<button type="button" class="sgm-icon-btn" data-ih="${name}" title="${title}" aria-label="${title}: ${esc(e.q)}">${icon(glyph)}</button>`;
        const prev = previousFor(e);
        const narrowMeta = `${typeName(e.type)}${e.s && !uncounted(e.s) ? ` · ${e.s.answered}/${e.s.queried} answered (${e.s.results} with results${e.s.failed ? `, ${e.s.failed} failed` : ''})` : ''}`;
        return `<tr data-id="${e.id}"><td><button type="button" class="ti-linkbtn hd-mono ih-value" data-ih="view" title="${esc(e.q)}">${esc(e.q)}</button><small class="hd-muted ih-narrow-meta">${esc(narrowMeta)}</small></td><td class="ih-col-type">${esc(typeName(e.type))}</td>
            <td class="ih-sources ih-col-sources">${sourcesCell(e)}</td><td>${badge(tone, label, hint)}</td><td>${esc(window.IocSearch.dateTime(e.t))}</td>
            <td><div class="sgm-row-actions">${act('view', 'visibility', 'View Results')}${act('rerun', 'redo', 'Run Again')}${menuHtml(`${prev ? `<button type="button" data-ih="compare">${icon('compare_arrows')} Compare with Previous</button>` : ''}<button type="button" data-ih="copy">${icon('content_copy')} Copy Indicator</button><button type="button" class="danger" data-ih="delete">${icon('delete')} Delete History Entry</button>`)}</div></td></tr>`;
    };
    function draw() {
        const f = state(), rows = select(page.entries, f), grid = $('history-grid');
        document.querySelectorAll('#history-subtabs [data-histtype]').forEach(tab => {
            const type = tab.dataset.histtype, count = tab.querySelector('.history-tab-count');
            tab.classList.toggle('active', type === f.type);
            tab.setAttribute('aria-pressed', String(type === f.type));
            count.textContent = type === 'all' ? page.entries.length : page.entries.filter(e => e.type === type).length;
            count.hidden = false;
        });
        // Infra Search keeps its investigations on the server. This list has only the older lookups of this browser.
        const older = page.view === 'infra-history', unused = older && !page.entries.length;
        $('history-older').hidden = !older || unused;
        hideList(unused);
        $('btn-clear-history').disabled = !page.entries.length;
        const reset = $('history-filters').querySelector('[data-ih="reset"]');
        reset.hidden = !filtered(f);
        f.page = Math.min(f.page, Math.max(1, Math.ceil(rows.length / f.size)));
        grid.innerHTML = rows.length ? `<div class="hd-table-wrap"><table class="hd-table ih-table"><thead><tr><th>Indicator</th><th class="ih-col-type">Type</th><th class="ih-col-sources">Sources</th><th>Status</th><th>Last Lookup</th><th>Actions</th></tr></thead>
                <tbody>${rows.slice((f.page - 1) * f.size, f.page * f.size).map(row).join('')}</tbody></table></div>`
            : filtered(f) ? stateHtml('search', 'No lookup matches', 'Change or clear the filters.')
                : stateHtml('empty', f.type === 'all' ? 'No lookups yet' : `No ${typeName(f.type)} lookups yet`, `Lookups are saved in this browser. The newest ${KEEP} of each type are kept.`);
        const bar = $('history-pager');
        if (!rows.length) { bar.style.display = 'none'; return; }
        window.renderPager(bar, { page: f.page, pageSize: f.size, total: rows.length, noun: 'lookups', onGo: to => { f.page = to; draw(); $('history-pane').scrollIntoView({ block: 'start' }); } });
        $('history-size').value = String(f.size);
    }

    /** Local, read-only comparison of two retained snapshots of the same canonical indicator (HIS-07). */
    function compareRecords(older, newer) {
        if (!older || !newer) return { comparable: false, reason: 'One of the saved snapshots is unavailable.', rows: [] };
        if (older.type !== newer.type || plain(older.q) !== plain(newer.q)) {
            return { comparable: false, reason: 'Snapshots must share the same canonical indicator and type.', rows: [] };
        }
        const metaA = older.lookup?.sources || {}, metaB = newer.lookup?.sources || {};
        const dataA = older.data || {}, dataB = newer.data || {};
        const ids = [...new Set([...Object.keys(metaA), ...Object.keys(metaB)])].sort();
        const isWithheld = (meta, data, id) => Boolean(meta?.payload_withheld || meta?.status === 'withheld' || data?.[id]?.not_saved || data?.[id]?.lookup_status === 'withheld');
        const isFailed = meta => Boolean(meta && window.IocSearch.STATUS[meta.status]?.group === 'failed');
        const fp = (meta, data, id) => {
            const payload = data?.[id];
            if (!payload || typeof payload !== 'object') return `status:${meta?.status || 'none'}`;
            try { return JSON.stringify(payload); } catch { return `status:${meta?.status || 'none'}`; }
        };
        const rows = ids.map(id => {
            const a = metaA[id], b = metaB[id];
            const label = b?.label || a?.label || id;
            const timeA = a?.at ? window.IocSearch.dateTime(a.at) : 'Unknown time';
            const timeB = b?.at ? window.IocSearch.dateTime(b.at) : 'Unknown time';
            let state = 'incomparable', tone = 'neutral', detail = '';
            if (!a || !b) {
                state = 'Unavailable';
                detail = !a ? 'Not queried in earlier snapshot' : 'Not queried in later snapshot';
            } else if (isWithheld(a, dataA, id) || isWithheld(b, dataB, id)) {
                state = 'Restricted';
                detail = 'Provider license prohibits saving payload in history';
            } else if (isFailed(a) || isFailed(b)) {
                state = 'Failed collection';
                tone = 'medium';
                detail = `${window.IocSearch.STATUS[a.status]?.label || a.status} to ${window.IocSearch.STATUS[b.status]?.label || b.status}`;
            } else if ((a.status === 'skipped' || b.status === 'skipped' || a.status === 'cancelled' || b.status === 'cancelled')) {
                state = 'Incomparable';
                detail = `${window.IocSearch.STATUS[a.status]?.label || a.status} to ${window.IocSearch.STATUS[b.status]?.label || b.status}`;
            } else {
                const sameStatus = a.status === b.status;
                const samePayload = fp(a, dataA, id) === fp(b, dataB, id);
                if (sameStatus && samePayload) {
                    state = 'Unchanged';
                    tone = 'valid';
                    detail = window.IocSearch.STATUS[b.status]?.label || b.status;
                } else {
                    state = 'Changed';
                    tone = 'medium';
                    detail = `${window.IocSearch.STATUS[a.status]?.label || a.status} to ${window.IocSearch.STATUS[b.status]?.label || b.status}`;
                }
            }
            return { id, label, state, tone, detail, timeA, timeB };
        });
        return { comparable: true, indicator: newer.q, type: newer.type, olderAt: older.t, newerAt: newer.t, rows };
    }

    async function openCompare(entry) {
        const account = owner();
        const prev = previousFor(entry);
        if (!prev) { window.showNotification('No earlier saved lookup for this indicator.'); return; }
        const [newer, older] = await Promise.all([read(entry.id, account), read(prev.id, account)]);
        const cmp = compareRecords(older, newer);
        if (!cmp.comparable) { window.showNotification(cmp.reason); return; }
        U.openModal({
            title: `Compare Saved Lookups: ${entry.q}`,
            body: `<p class="hd-muted">Read-only local comparison between <strong>${esc(window.IocSearch.dateTime(cmp.olderAt))}</strong> and <strong>${esc(window.IocSearch.dateTime(cmp.newerAt))}</strong>. Zero provider requests are sent. Missing, failed, restricted, or incomparable observations do not indicate absence or remediation.</p>
                ${cmp.rows.length ? `<div class="hd-table-wrap"><table class="hd-table"><thead><tr><th>Source</th><th>Comparison</th><th>Details</th><th>Earlier / Later Retrieved</th></tr></thead>
                <tbody>${cmp.rows.map(r => `<tr><td><strong>${esc(r.label)}</strong></td><td>${badge(r.tone, r.state)}</td><td>${esc(r.detail)}</td><td><small class="hd-muted">${esc(r.timeA)} to ${esc(r.timeB)}</small></td></tr>`).join('')}</tbody></table></div>`
                : stateHtml('empty', 'No comparable source metadata', 'One or both snapshots predate per-source collection metadata.')}`,
            footer: '<button type="button" class="sigma-btn-secondary" data-modal-close>Close</button>',
        });
    }

    async function act(name, entry) {
        const account = owner();
        if (name === 'copy') { await copyText(entry.q); window.showNotification('Indicator copied.'); return; }
        if (name === 'rerun') { hooks.rerun(entry); return; }
        if (name === 'compare') { await openCompare(entry); return; }
        if (name === 'view' && statusOf(entry) === 'running') { hooks.resume(); return; }
        if (name === 'view') {
            const record = await read(entry.id, account);
            if (record) hooks.view(record);
            else { window.showNotification('This lookup is no longer in the history.'); refresh(); }
            return;
        }
        if (!await window.mantisConfirm({ title: 'Delete History Entry', message: `Delete the saved lookup of ${entry.q} from ${window.IocSearch.dateTime(entry.t)}? Cases, the IOC Registry and saved evidence are not changed.`, confirmText: 'Delete', danger: true })) return;
        if (owner() !== account) { window.showNotification('Account changed; deletion cancelled.'); refresh(); return; }
        await remove(entry.id, account);
        await refresh();
        window.showNotification('History entry deleted.');
    }
    const guarded = work => work.catch(error => { console.error('Lookup history:', error); window.showNotification('The lookup history could not be changed or read.'); });

    function init(given) {
        Object.assign(hooks, given);
        const pane = $('history-pane');
        pane.addEventListener('click', event => {
            const target = event.target.closest('[data-ih]'), id = Number(event.target.closest('tr[data-id]')?.dataset.id), entry = page.entries.find(e => e.id === id);
            if (target?.dataset.ih === 'retry') refresh();
            else if (target?.dataset.ih === 'reset') { const { type, sort, size } = state(); page.views[page.view] = { ...blank(), type, sort, size }; open(page.view); }
            else if (entry && target) guarded(act(target.dataset.ih, entry));
            // Selecting text or using the menu does not open the row.
            else if (entry && !event.target.closest('button, .hd-menu') && !String(window.getSelection())) guarded(act('view', entry));
        });
        $('history-filters').addEventListener('input', event => {
            const field = event.target.dataset.field, f = state();
            if (!field) return;
            f[field] = event.target.value;
            f.page = 1;
            pane.querySelector('.ih-dates').hidden = f.range !== 'custom';
            draw();
        });
        $('history-size').addEventListener('change', event => { Object.assign(state(), { size: Number(event.target.value), page: 1 }); draw(); });
        $('history-subtabs').addEventListener('click', event => {
            const tab = event.target.closest('[data-histtype]');
            if (tab) { Object.assign(state(), { type: tab.dataset.histtype, page: 1 }); draw(); }
        });
        document.addEventListener('mantis:user-changed', () => { page.entries = []; if (page.view && visible()) { draw(); refresh(); } });
        $('btn-clear-history').addEventListener('click', () => guarded((async () => {
            const account = owner();
            const infra = page.view === 'infra-history', n = page.entries.length;
            if (!await window.mantisConfirm({ title: 'Clear History', message: `Delete all ${n} saved ${infra ? 'infrastructure' : 'IOC'} ${n === 1 ? 'lookup' : 'lookups'}, including those that the filters hide? Cases, the IOC Registry, saved evidence and settings are not changed.`, confirmText: 'Clear History', danger: true })) return;
            if (owner() !== account) { window.showNotification('Account changed; clear cancelled.'); refresh(); return; }
            await clear(infra ? ['infra'] : Object.keys(TYPES), account);
            await refresh();
            window.showNotification('History cleared.');
        })()));
    }

    /** Shows one entry of list(), like its row on the history page does. */
    const openEntry = entry => guarded(act('view', entry));

    window.IocHistory = { STATUS, statusOf, init, open, openEntry, save, list, read, remove, clear, select, blank, withoutRestricted, compareRecords };
})();

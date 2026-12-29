// Background activity: a small indicator next to Quick Lookup while MANTIS downloads reference data.
// It never covers a page. Details open only on request. When everything is done, a compact "Data ready" stays.
(() => {
    'use strict';
    const API = `${window.location.protocol === 'file:' ? 'http://127.0.0.1:9999' : window.location.origin}/api/meta/startup-progress`;
    const BUSY_MS = 1500, IDLE_MS = 30000; // idle: notices downloads that the weekly update or another page starts
    const WATCH_MS = 15000; // a sync that was just requested can need a moment until it reports progress
    const SEEN_KEY = 'mantis_activity_seen';
    const OFFLINE_MS = 5000, OFFLINE_AFTER = 2; // one missed answer is not a lost connection
    const GROUP = { running: 'running', waiting: 'waiting', done: 'ready', skipped: 'cached', error: 'failed', timed_out: 'failed' };
    const groupOf = task => task.inactive ? 'unused' : GROUP[task.state] || 'waiting';
    const retried = new Set(); // tasks that the user started again and that have not ended yet
    const $ = id => document.getElementById(id);
    const rows = new Map(); // task key -> { group, el }, kept so that an update does not take the focus or restart an animation
    let timer = 0, watchUntil = 0, misses = 0, answeredAt = null, polling = false, wasActive = false, failed = [], spoken = '';

    const el = (tag, cls, text) => Object.assign(document.createElement(tag), { className: cls || '', textContent: text ?? '' });
    const bytes = n => n < 1048576 ? `${Math.round(n / 1024)} KB` : `${(n / 1048576).toFixed(1)} MB`;
    const signature = () => failed.map(task => `${task.key}@${task.updated_at}`).join();
    const seen = () => { try { return sessionStorage.getItem(SEEN_KEY); } catch { return null; } };

    // ---- Details ----
    function setOpen(open) {
        const panel = $('ws-activity-panel'), button = $('ws-activity-btn'), inside = panel.contains(document.activeElement);
        panel.hidden = !open;
        button.setAttribute('aria-expanded', String(open));
        if (!open && inside) button.focus();
    }
    function hide() {
        const box = $('ws-activity'), focused = box.contains(document.activeElement);
        setOpen(false);
        box.hidden = true;
        if (focused) $('ws-quick-lookup-btn')?.focus();
    }
    /** Python wraps the reason of a network error in words that say nothing to a reader. */
    const reason = task => (task.message || (task.state === 'timed_out' ? 'The download timed out.' : 'The download failed.')).replace(/<urlopen error (?:\[[^\]]*\] )?(.*?)>/, '$1');
    function fill(row, task, group) {
        if (group === 'running') {
            // After the last byte or file, MANTIS unpacks or imports. Nobody measures that part, so the bar shows activity and no number.
            const inBytes = task.unit === 'bytes', known = task.total > 0 && task.done < task.total;
            const amount = known ? (inBytes ? `${bytes(task.done)} of ${bytes(task.total)}` : `${task.done.toLocaleString()} of ${task.total.toLocaleString()}`) : !task.total && inBytes && task.done ? bytes(task.done) : '';
            window.MantisUtils.showProgress(row, { label: task.label, percent: known ? task.done / task.total * 100 : null, detail: `${retried.has(task.key) ? 'Retrying: ' : ''}${task.message || 'Downloading'}`, meta: amount });
            return;
        }
        if (!row.firstChild) {
            row.append(el('span', 'ws-activity-name'), el('span', 'ws-activity-note'));
            if (group === 'failed' && mayRetry(task)) {
                const button = el('button', 'sigma-btn-secondary hd-small');
                button.innerHTML = `${window.MantisUtils.icon('refresh')}<span>Retry</span>`;
                button.type = 'button';
                button.setAttribute('aria-label', `Retry ${task.label}`);
                button.addEventListener('click', () => retry(task.key, button, row));
                row.append(button);
            }
        }
        row.children[0].textContent = task.label;
        const note = group === 'failed' ? reason(task) : (task.message || '').replace(' (cached)', ''); // the heading says it already
        if (!row.dataset.error) row.children[1].textContent = group === 'waiting' ? (retried.has(task.key) ? 'Retrying' : '') : group === 'failed' && !mayRetry(task) ? `${note.replace(/[.\s]*$/, '.')} MANTIS tries again at its next start.` : note;
    }
    function showGroup(group, tasks) {
        const section = $(`ws-activity-${group}`), list = section.querySelector('.ws-activity-list');
        section.hidden = !tasks.length;
        section.querySelector('.ws-activity-number').textContent = tasks.length;
        const wanted = tasks.map(task => {
            let row = rows.get(task.key);
            if (row?.group !== group || row.stamp !== (group === 'failed' ? task.updated_at : 0)) rows.set(task.key, row = { group, stamp: group === 'failed' ? task.updated_at : 0, el: el('div', 'ws-activity-row') });
            fill(row.el, task, group);
            return row.el;
        });
        // Rows that stay are not moved, because a moved row starts its animation again.
        for (const row of [...list.children]) if (!wanted.includes(row)) row.remove();
        wanted.forEach((row, i) => { if (list.children[i] !== row) list.insertBefore(row, list.children[i] || null); });
    }
    const mayRetry = task => task.can_retry && (window.MantisAuth?.isAdmin?.() ?? true);

    async function retry(key, button, row) {
        button.disabled = true;
        const label = button.lastElementChild;
        label.textContent = 'Starting';
        delete row.dataset.error;
        try {
            const answer = await fetch(`${API}/retry/${encodeURIComponent(key)}`, { method: 'POST', credentials: 'same-origin' });
            if (!answer.ok) {
                const detail = (await answer.json().catch(() => ({}))).detail;
                throw new Error(typeof detail === 'string' ? detail : `MANTIS answered with HTTP ${answer.status}.`);
            }
            retried.add(key);
            return watch(); // the next answer moves the row to the active downloads
        } catch (error) {
            row.dataset.error = '1';
            row.children[1].textContent = `The retry did not start. ${error instanceof TypeError ? 'MANTIS could not be reached.' : error.message}`;
        }
        button.disabled = false;
        label.textContent = 'Retry';
    }

    // ---- Indicator ----
    function indicator(state, icon, label, count, title) {
        const button = $('ws-activity-btn'), glyph = button.querySelector('.ws-action-icon');
        $('ws-activity').hidden = false;
        $('ws-activity').dataset.state = state;
        glyph.textContent = icon;
        glyph.classList.toggle('mantis-spin', state === 'running');
        button.querySelector('.ws-action-label').textContent = label;
        button.querySelector('.ws-activity-count').textContent = count;
        button.querySelector('.ws-activity-failed').textContent = state === 'running' && failed.length ? `${failed.length} failed` : '';
        button.title = title;
        button.setAttribute('aria-label', `Background activity: ${title}`);
    }
    /** For screen readers: only the start, new failures and the end, not every step. */
    function say(text) {
        if (text !== spoken) $('ws-activity-status').textContent = spoken = text;
    }
    function render(tasks) {
        const groups = { running: [], failed: [], waiting: [], ready: [], cached: [], unused: [] };
        for (const task of tasks) {
            const group = groupOf(task);
            if (group !== 'running' && group !== 'waiting') retried.delete(task.key);
            groups[group].push(task);
        }
        const total = tasks.length - groups.unused.length;
        failed = groups.failed;
        const active = groups.running.length + groups.waiting.length, ready = groups.ready.length + groups.cached.length;
        const failures = failed.length ? `${failed.length} ${failed.length === 1 ? 'download' : 'downloads'} failed` : '';
        for (const group of Object.keys(groups)) showGroup(group, groups[group]);
        const summary = `${ready} of ${total} datasets ready`;
        if (total) window.MantisUtils.showProgress($('ws-activity-total'), { label: summary, percent: ready / total * 100, state: active ? 'running' : failed.length ? 'failed' : 'completed', detail: [groups.running.length ? `${groups.running.length} downloading` : '', groups.waiting.length ? `${groups.waiting.length} waiting` : '', failed.length ? `${failed.length} failed` : ''].filter(Boolean).join(', ') });
        $('ws-activity-dismiss').hidden = Boolean(active) || !failed.length;
        notice(!active && failures ? 'MANTIS keeps the data that it already has.' : '');

        if (active) {
            indicator('running', 'progress_activity', 'Preparing data', `${ready}/${total}`, [summary, failures].filter(Boolean).join(', '));
            say(failures || 'MANTIS prepares reference data in the background.');
        } else if (failed.length) {
            if (seen() === signature()) hide();
            else indicator('failed', 'error', failures, '', failures);
            say(failures);
        } else if (total) {
            indicator('done', 'check_circle', 'Data ready', '', summary);
            if (wasActive) say('The reference data is ready.');
        } else hide();
        wasActive = active > 0;
    }

    function notice(text) {
        $('ws-activity-text').textContent = text;
        $('ws-activity-text').hidden = !text;
    }
    /** MANTIS is starting or was stopped. The last known state stays, but nothing may look as if it still moves. */
    function offline() {
        if (!answeredAt) return;
        notice(`MANTIS does not answer. This is the state of ${answeredAt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}. Trying again.`);
        if (!wasActive) return;
        indicator('offline', 'link_off', 'Disconnected', '', 'MANTIS does not answer');
        say('MANTIS does not answer. Trying again.');
    }

    // ---- Polling ----
    async function poll() {
        if (polling) return;
        polling = true;
        clearTimeout(timer);
        try {
            if (!document.hidden) {
                const answer = await fetch(API, { cache: 'no-store', signal: AbortSignal.timeout(10000) });
                if (answer.status >= 500) throw new Error(`HTTP ${answer.status}`);
                if (answer.ok) {
                    const { tasks = [] } = await answer.json();
                    misses = 0;
                    answeredAt = new Date();
                    render(tasks);
                }
            }
        } catch (error) {
            misses += 1;
            if (misses >= OFFLINE_AFTER) offline();
        }
        polling = false;
        timer = setTimeout(poll, misses >= OFFLINE_AFTER ? OFFLINE_MS : misses || wasActive || Date.now() < watchUntil ? BUSY_MS : IDLE_MS);
    }
    function watch() {
        watchUntil = Date.now() + WATCH_MS;
        return poll();
    }

    function start() {
        $('ws-activity-btn').addEventListener('click', () => setOpen($('ws-activity-panel').hidden));
        $('ws-activity-close').addEventListener('click', () => { setOpen(false); $('ws-activity-btn').focus(); });
        $('ws-activity-dismiss').addEventListener('click', () => { try { sessionStorage.setItem(SEEN_KEY, signature()); } catch { /* no storage */ } hide(); });
        document.addEventListener('click', event => { if (!$('ws-activity-panel').hidden && event.target.isConnected && !$('ws-activity').contains(event.target)) setOpen(false); }, true);
        $('ws-activity').addEventListener('keydown', event => { if (event.key === 'Escape' && !$('ws-activity-panel').hidden) { event.stopPropagation(); setOpen(false); $('ws-activity-btn').focus(); } });
        document.addEventListener('visibilitychange', () => { if (!document.hidden) poll(); });
        watch();
    }
    /** Pages call this after they started a synchronization. The indicator appears, the details stay closed. */
    window.showStartupProgress = watch;

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
})();

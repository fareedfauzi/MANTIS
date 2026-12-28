/**
 * MANTIS AI availability gate.
 *
 * One place that knows whether MANTIS AI can be used and which controls need it.
 * State comes from /api/ai/availability (or the settings payload ai.js already
 * loads), which reads saved state only and never contacts the AI provider.
 */
(function () {
    'use strict';

    const POLL_MS = 30000;

    // Controls that need MANTIS AI. `when` narrows a gate to the cases that use it.
    const labUsesMantisAI = () => document.getElementById('bl-run-use-mantis-ai')?.checked ?? true;
    const GATES = [
        { feature: 'Native Query Converter', controls: ['#hl-convert', '#hl-run-converter'] },
        { feature: 'AI briefs and reports', controls: ['#todays-ai-brief', '#todays-ai-report'] },
        { feature: 'AI article analysis', controls: ['#cti-ai-summary', '#cti-ioc-extractor'] },
        { feature: 'AI conversion and repair', note: 'Standard (pySigma) conversion remains available.', controls: ['.sigma-mode-btn[data-mode="ai"]', '.sigma-mode-btn[data-mode="ai_repair"]', '#sigma-btn-repair-with-ai', '#sigma-view-convert[data-ai-mode] #sigma-btn-run-convert'] },
        { feature: 'AI tagging and briefs', note: 'Existing reports remain available.', controls: ['[data-ir-tag]', '[data-ir-brief]'] },
        { feature: 'MANTIS AI assistance', controls: ['#ai-summary', '#ai-pivots', '#ai-report', '#ai-agent-start', '#ai-send'] },
        { feature: 'AI report drafts', note: 'Reports can still be created and exported.', controls: ['#ti-report-ai'] },
        { feature: 'AI summaries', controls: ['.synthesis-retry'] },
        { feature: 'the AI Rule Assistant', note: 'Rule editing, validation, and testing still work.', controls: ['#yara-ai-explain', '#yara-ai-error', '#yara-ai-autofix'] },
        { feature: 'AI Fix', note: 'Rule editing and validation still work.', controls: ['#yara-rule-modal-ai-fix-btn', '#yara-alert-ai-fix-cta'] },
        { feature: 'AI-assisted parsing', note: 'Manual parser editing and testing still work.', controls: ['#cs-parser-ai'] },
        { feature: 'AI analysis options', note: 'Disassembly and other analysis steps still work.', controls: ['#bl-run-rename-functions', '#bl-run-rename-variables', '#bl-run-analyze', '#bl-run-autonomous'], when: labUsesMantisAI },
    ];

    const CONTROLS = GATES.flatMap(g => g.controls).join(',');

    let status = { available: true, state: 'unknown', message: '', reason: '' };
    let inFlight = null;
    let checking = false;
    let popover = null; // { el, anchor, feature, note, checked }
    const listeners = [];
    const observed = new WeakSet();

    const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

    function message(feature = 'this feature') {
        switch (status.state) {
            case 'not_configured': return `MANTIS AI is not configured. Configure an AI provider in Settings to enable ${feature}.`;
            case 'disconnected': return 'MANTIS AI is currently disconnected. Check your provider connection and try again.';
            case 'disabled': return 'MANTIS AI is disabled. Enable it in Settings to use this feature.';
            default: return '';
        }
    }

    const HEADINGS = {
        not_configured: 'MANTIS AI not configured',
        disconnected: 'MANTIS AI disconnected',
        disabled: 'MANTIS AI disabled',
    };

    const icon = name => `<span class="material-symbols-outlined" aria-hidden="true">${name}</span>`;

    const gateFor = el => {
        const gate = GATES.find(g => el.matches(g.controls.join(',')));
        return gate && (!gate.when || gate.when()) ? gate : null;
    };

    // ---- Warning popover: shown only when someone uses an unavailable control ----

    function renderPopover() {
        const { el, feature, note, checked } = popover;
        const down = status.state === 'disconnected';
        const technical = status.reason
            ? `<details><summary>Technical details</summary><p>${esc(status.reason)}</p></details>` : '';
        const open = el.querySelector('details')?.open;
        const focused = el.contains(document.activeElement) ? document.activeElement.dataset.aiAction : '';
        el.innerHTML = `<div class="ai-popover-head">${icon(down ? 'link_off' : 'info')}
                <strong id="ai-popover-title">${esc(HEADINGS[status.state] || 'MANTIS AI unavailable')}</strong>
                <button type="button" class="ai-popover-close" data-ai-action="close" aria-label="Dismiss">${icon('close')}</button></div>
            <p>${esc(message(feature))}${note ? ` ${esc(note)}` : ''}</p>
            ${checked && !checking ? '<p role="status">Checked just now. MANTIS AI is still unavailable.</p>' : ''}
            <div class="ai-popover-actions">
                <button type="button" class="btn-secondary" data-ai-action="recheck" ${checking ? 'aria-disabled="true"' : ''}>${icon('refresh')} ${checking ? 'Checking...' : 'Check Again'}</button>
                <button type="button" class="btn-secondary" data-ai-action="settings">${icon('settings')} AI Settings</button>
            </div>${technical}`;
        if (open) el.querySelector('details')?.setAttribute('open', '');
        if (focused) el.querySelector(`[data-ai-action="${focused}"]`)?.focus();
        placePopover();
    }

    function placePopover() {
        if (!popover) return;
        const { el, anchor } = popover;
        const box = anchor.getClientRects().length ? anchor.getBoundingClientRect() : null;
        if (!box) { closePopover(); return; }
        const gap = 8;
        const { offsetWidth: w, offsetHeight: h } = el;
        const below = box.bottom + gap + h <= window.innerHeight - gap;
        const top = below ? box.bottom + gap : Math.max(gap, box.top - gap - h);
        el.style.top = `${Math.round(top)}px`;
        el.style.left = `${Math.round(Math.max(gap, Math.min(box.left, document.documentElement.clientWidth - w - gap)))}px`;
    }

    function closePopover(restoreFocus = false) {
        if (!popover) return;
        const { el, anchor } = popover;
        popover = null;
        el.remove();
        if (restoreFocus && anchor.isConnected) anchor.focus();
    }

    function warn(anchor, feature, note = '') {
        closePopover();
        const el = document.createElement('div');
        el.className = 'ai-popover';
        el.setAttribute('role', 'alertdialog');
        el.setAttribute('aria-labelledby', 'ai-popover-title');
        // A native modal dialog covers everything outside itself.
        (anchor.closest('dialog[open]') || document.body).appendChild(el);
        popover = { el, anchor, feature, note, checked: false };
        renderPopover();
        el.querySelector('[data-ai-action="recheck"]').focus({ preventScroll: true });
    }

    /** For AI actions that do not start from a gated control. Returns true if AI can be used. */
    function require(anchor, feature, note) {
        if (status.available) return true;
        warn(anchor, feature, note);
        return false;
    }

    // Capture phase on window: runs before any handler of the control itself.
    window.addEventListener('click', e => {
        const target = e.target instanceof Element ? e.target : null;
        const action = target?.closest('.ai-popover [data-ai-action]')?.dataset.aiAction;
        if (popover?.el.contains(target)) {
            e.stopPropagation(); // clicks here must not close a menu or dialog underneath
            if (action === 'close') closePopover(true);
            else if (action === 'recheck') recheck();
            else if (action === 'settings') openSettings();
            return;
        }
        // A label click is followed by a click on its checkbox, which is handled below.
        const control = status.available ? null : target?.closest(CONTROLS);
        const gate = control && !control.disabled ? gateFor(control) : null;
        // Turning an AI option off is always allowed; `checked` is already the new value here.
        if (gate && !(control.type === 'checkbox' && !control.checked)) {
            e.preventDefault();
            e.stopImmediatePropagation();
            warn(control.type === 'checkbox' ? control.closest('label') || control : control, gate.feature, gate.note);
            return;
        }
        if (popover && !target?.closest('label')?.contains(popover.anchor)) closePopover();
    }, true);

    window.addEventListener('keydown', e => {
        if (e.key !== 'Escape' || !popover) return;
        e.preventDefault();
        e.stopImmediatePropagation();
        closePopover(true);
    }, true);
    window.addEventListener('scroll', placePopover, true);
    window.addEventListener('toggle', placePopover, true);
    window.addEventListener('resize', placePopover);

    // ---- Control state ----

    // A feature re-enables its button when an AI request ends: pick up a failure
    // that request recorded.
    const observer = new MutationObserver(records => {
        if (status.available && records.some(r => !r.target.disabled)) refresh();
    });

    // Blocked controls stay clickable so they can explain themselves; the click
    // handler above keeps the feature from running.
    function apply() {
        for (const control of document.querySelectorAll(CONTROLS)) {
            if (!observed.has(control)) {
                observed.add(control);
                observer.observe(control, { attributes: true, attributeFilter: ['disabled'] });
            }
            const blocked = !status.available && Boolean(gateFor(control));
            if (blocked === control.hasAttribute('data-ai-blocked')) continue;
            control.toggleAttribute('data-ai-blocked', blocked);
            if (blocked) control.setAttribute('aria-disabled', 'true');
            else control.removeAttribute('aria-disabled');
        }
        if (popover) { if (status.available) closePopover(); else renderPopover(); }
    }

    function set(next) {
        if (!next || typeof next.available !== 'boolean') return;
        const changed = next.state !== status.state;
        status = next;
        apply();
        if (changed) listeners.forEach(fn => { try { fn(status); } catch (e) { console.warn('AI availability listener failed:', e); } });
    }

    function refresh() {
        if (inFlight) return inFlight;
        // Before sign-in there is no user to check, and a 401 would reopen the login prompt.
        if (window.isServerMode?.() && !window.MantisAuth?.getUser?.()) return Promise.resolve(status);
        inFlight = fetch('/api/ai/availability', { cache: 'no-store' })
            .then(res => (res.ok ? res.json() : null))
            .then(set)
            .catch(() => { /* backend unreachable: keep the last known state */ })
            .then(() => { inFlight = null; return status; });
        return inFlight;
    }

    // User-initiated: runs the existing Test Connection check on the saved settings.
    // Without a usable configuration there is nothing to test, only state to re-read.
    async function recheck() {
        if (checking) return;
        checking = true;
        apply();
        try {
            if (status.state === 'disconnected') {
                await fetch('/api/ai/test', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
            }
        } catch { /* the refresh below reports the outcome */ }
        await refresh();
        checking = false;
        if (popover) popover.checked = true;
        apply();
    }

    function openSettings() {
        const source = popover?.anchor;
        closePopover();
        // Full-screen dialogs would cover the settings page.
        source?.closest('#cti-modal-overlay')?.querySelector('#cti-modal-close')?.click();
        source?.closest('#yara-rule-modal-overlay')?.querySelector('#yara-rule-modal-close')?.click();
        source?.closest('#cs-modal')?.querySelector('#cs-modal-close')?.click();
        if (source?.closest('#hl-detail')) document.getElementById('hl-close')?.click();
        if (source?.closest('#mantis-ai-panel')) document.getElementById('ai-minimize')?.click();
        window.openSettingsSection?.('ai');
    }

    const gatedControlVisible = () => popover || [...document.querySelectorAll(CONTROLS)].some(el => el.getClientRects().length > 0);
    setInterval(() => { if (!document.hidden && gatedControlVisible()) refresh(); }, POLL_MS);
    window.addEventListener('focus', () => { if (gatedControlVisible()) refresh(); });

    window.MantisAIGate = {
        get status() { return status; },
        set, refresh, apply, require,
        onChange: fn => { listeners.push(fn); },
    };
})();

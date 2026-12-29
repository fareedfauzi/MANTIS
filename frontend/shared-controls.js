// Behaviour of shared controls on every page, drawer and dialog: segmented tabs, scrolling tables and form hints.
// Modules only write the markup. Whatever they add or redraw later is covered as well.
(() => {
    'use strict';
    const TABS = '.mantis-tabs';
    const TABLES = '.hd-table-wrap, .ctl-table-scroll, .vi-table-scroll, .df-table-scroll, .exposure-table-wrap, .mantis-md-table';
    const MARK = { tab: 'aria-selected', radio: 'aria-checked' }; // every other button is a toggle: aria-pressed
    const text = el => el ? [...el.childNodes].filter(n => n.nodeType === 3 || !n.matches?.('small, .material-symbols-outlined, [class*="badge"]')).map(n => n.textContent).join(' ').replace(/\s+/g, ' ').trim() : '';
    const set = (el, name, value) => { if (el.getAttribute(name) !== value) el.setAttribute(name, value); };
    /** The heading that a person sees above the element. */
    function heading(el) {
        for (let box = el.parentElement; box && box !== document.body; box = box.parentElement) {
            const found = [...box.querySelectorAll('h1, h2, h3, h4')].filter(h => h.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_FOLLOWING && text(h)).pop();
            if (found) return text(found);
        }
        return '';
    }

    // ---- Segmented tabs ----
    // role="tablist": one stop for Tab, arrow keys choose. role="group": ordinary buttons, one is pressed.
    const buttonsOf = group => [...group.children].filter(el => el.matches('button'));
    function syncTabs(group) {
        const buttons = buttonsOf(group);
        if (!buttons.length) return;
        if (!group.hasAttribute('role')) group.setAttribute('role', 'group');
        if (!group.hasAttribute('aria-label')) { const name = heading(group); if (name) group.setAttribute('aria-label', `${name} views`); }
        const single = { tablist: 'tab', radiogroup: 'radio' }[group.getAttribute('role')], mark = MARK[single] || 'aria-pressed';
        const byClass = buttons.some(b => b.classList.contains('active'));
        for (const b of buttons) {
            if (single) set(b, 'role', single);
            if (byClass) set(b, mark, String(b.classList.contains('active')));
            else if (!b.hasAttribute(mark)) b.setAttribute(mark, 'false');
        }
        if (single) {
            const chosen = buttons.find(b => b.getAttribute(mark) === 'true') || buttons[0];
            buttons.forEach(b => set(b, 'tabindex', b === chosen ? '0' : '-1'));
        }
    }
    let waiting = null; // a choice whose group is drawn again a moment later, for example after a request
    function keepFocus() {
        if (!waiting || (document.activeElement !== document.body && document.activeElement?.isConnected)) return;
        if (Date.now() > waiting.until) { waiting = null; return; }
        const group = [...document.querySelectorAll(TABS)].find(g => g.getAttribute('aria-label') === waiting.name && g.getClientRects().length);
        buttonsOf(group || document.createElement('div'))[waiting.at]?.focus();
    }
    // On window, so that a module with keys of its own (Infra Search, C2 & Tool Exposure) goes first.
    window.addEventListener('keydown', event => {
        const group = event.target.closest?.(TABS);
        if (event.defaultPrevented || !group || event.ctrlKey || event.altKey || event.metaKey || !['tablist', 'radiogroup'].includes(group.getAttribute('role'))) return;
        const all = buttonsOf(group), usable = all.filter(b => !b.disabled && b.getClientRects().length), at = usable.indexOf(event.target.closest('button')), last = usable.length - 1;
        const to = usable[{ ArrowRight: at === last ? 0 : at + 1, ArrowDown: at === last ? 0 : at + 1, ArrowLeft: at ? at - 1 : last, ArrowUp: at ? at - 1 : last, Home: 0, End: last }[event.key]];
        if (at < 0 || !to) return;
        event.preventDefault();
        waiting = { name: group.getAttribute('aria-label'), at: all.indexOf(to), until: Date.now() + 1500 };
        to.focus();
        to.click();
        keepFocus();
    });

    // ---- Tables that scroll sideways ----
    // Only while something is cut off: a stop for the keyboard with a name, and a fixed column for the row actions (styles.css).
    function measure(wrap) {
        const over = wrap.scrollWidth > wrap.clientWidth + 1;
        wrap.classList.toggle('is-scrollable', over);
        if (over && !wrap.hasAttribute('tabindex')) {
            wrap.dataset.ownStop = '1';
            wrap.tabIndex = 0;
            wrap.setAttribute('role', 'region');
            if (!wrap.hasAttribute('aria-label')) wrap.setAttribute('aria-label', `${heading(wrap) || 'Table'}, scrolls sideways`);
        } else if (!over && wrap.dataset.ownStop && document.activeElement !== wrap) {
            delete wrap.dataset.ownStop;
            wrap.removeAttribute('tabindex');
            wrap.removeAttribute('role');
        }
    }
    const sizes = new ResizeObserver(entries => new Set(entries.map(e => e.target.closest(TABLES))).forEach(wrap => wrap && measure(wrap)));
    function watchTable(wrap) {
        sizes.observe(wrap);
        const table = wrap.querySelector('table');
        if (table) sizes.observe(table);
    }

    // ---- Form hints ----
    // <span class="cm-label">Tags <small>Optional</small></span>: the name is "Tags", the hint is its description.
    let ids = 0;
    function describe(field) {
        const label = field.querySelector('.cm-label'), hint = label?.querySelector('small');
        const control = field.querySelector('input:not([type="hidden"], [type="checkbox"], [type="radio"]), select, textarea');
        if (!hint?.textContent.trim() || !control || control.hasAttribute('aria-describedby')) return;
        hint.id ||= `field-hint-${++ids}`;
        control.setAttribute('aria-describedby', hint.id);
        if (!control.hasAttribute('aria-label')) control.setAttribute('aria-label', text(label));
    }

    const SHARED = [[TABS, syncTabs], [TABLES, watchTable], ['.cm-field', describe]];
    function added(root) {
        for (const [selector, work] of SHARED) {
            const around = root.closest(selector);
            if (around) work(around);
            root.querySelectorAll(selector).forEach(work);
        }
    }
    function start() {
        added(document.body);
        new MutationObserver(records => {
            const groups = new Set();
            let grew = false;
            for (const { type, target, addedNodes } of records) {
                if (type === 'attributes') { const group = target.parentElement; if (group?.matches(TABS)) groups.add(group); continue; }
                for (const node of addedNodes) if (node.nodeType === 1 && node.isConnected) { added(node); grew = true; }
            }
            groups.forEach(syncTabs);
            if (grew) keepFocus();
        }).observe(document.body, { subtree: true, childList: true, attributes: true, attributeFilter: ['class', 'aria-selected', 'aria-pressed', 'aria-checked'] });
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
})();

/**
 * MANTIS Shared Frontend Utilities (extracted from app.js in Phase 6).
 * Exposes window.MantisUtils for safe HTML escaping, IOC defanging, and formatting.
 */
(function () {
    'use strict';

    function escapeHtml(val) {
        return String(val ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function defangIoc(val) {
        const s = String(val ?? '').trim();
        if (!s) return '';
        return s
            .replace(/^https:\/\//i, 'hxxps://')
            .replace(/^http:\/\//i, 'hxxp://')
            .replace(/\./g, '[.]');
    }

    function formatBytes(bytes) {
        const n = Number(bytes) || 0;
        if (n >= 1024 * 1024 * 1024) return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
        if (n >= 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + ' MB';
        if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
        return n + ' B';
    }

    /**
     * YARA rule name for display only. Keep the original identifier for requests,
     * exports, file names, and source code.
     */
    const YARA_TERMS = {
        free: 'Free to use.', credit: 'Name the author when you share it.', no_commercial: 'Commercial use is not allowed.', no_changes: 'Changed copies may not be shared.', same_license: 'Share changed copies under the same license.',
        keep_notice: 'Keep the license notice.', read_license: 'Read the license before you share the rule.', license_not_stated: 'Without a license, ask the author before you share or reuse the rule.'
    };
    /** License and sharing level of a YARA rule. rights: what rule_rights() in yara_repos.py returns. */
    function yaraRightsHtml(rights) {
        const r = rights || {}, link = safeUrl(r.license_url), license = escapeHtml(r.license || 'Not stated');
        const line = (label, html) => `<div>${label}: ${html}</div>`;
        return line('License', link ? `<a href="${escapeHtml(link)}" target="_blank" rel="noopener noreferrer">${license}</a>` : license)
            + `<div class="hd-muted">${(r.terms || ['license_not_stated']).map(t => YARA_TERMS[t] || '').join(' ')}</div>`
            + line('Rule text', escapeHtml(r.sharing_tlp || 'Sharing level not stated')) + (r.matching_tlp ? line('Match results', escapeHtml(r.matching_tlp)) : '')
            + (r.restricted ? '<div><span class="sigma-badge high">Limited sharing</span></div><div class="hd-muted">The author limits who may see this rule. MANTIS leaves its text out of cases, ZIP downloads and AI requests.</div>' : '');
    }

    function yaraDisplayName(name, fallback = 'Unnamed rule') {
        return String(name ?? '').replace(/_+/g, ' ').trim() || fallback;
    }

    const PROGRESS_STATES = { completed: 'Completed', failed: 'Failed', cancelled: 'Cancelled' };

    /**
     * Progress indicator for every long-running operation.
     * `percent` must be measured. Leave it null while the remaining work is unknown,
     * which shows the animated indeterminate bar.
     * @param {{percent?: number|null, state?: string, label?: string, detail?: string, meta?: string}} options
     */
    function progressHtml({ percent = null, state = 'running', label = '', detail = '', meta = '' } = {}) {
        const ended = state in PROGRESS_STATES;
        const known = percent !== null && percent !== undefined && Number.isFinite(Number(percent));
        // 100% is shown only for finished work.
        const value = state === 'completed' ? 100 : known ? Math.max(0, Math.min(ended ? 100 : 99, Math.floor(Number(percent)))) : null;
        const animated = value === null && !ended;
        return `<div class="mantis-progress is-${ended ? state : 'running'} ${animated ? 'is-indeterminate' : ''}">
            <div class="mantis-progress-row"><span class="mantis-progress-label">${escapeHtml(label || PROGRESS_STATES[state] || 'Working')}</span><strong class="mantis-progress-value">${value === null ? '' : `${value}%`}</strong></div>
            <div class="mantis-progress-track" role="progressbar" aria-label="${escapeHtml(label || 'Progress')}" ${value === null ? '' : `aria-valuemin="0" aria-valuemax="100" aria-valuenow="${value}"`}><span class="mantis-progress-fill" ${animated ? '' : `style="width:${value ?? 100}%"`}></span></div>
            <div class="mantis-progress-row mantis-progress-foot"><span class="mantis-progress-detail">${escapeHtml(detail)}</span><span class="mantis-progress-meta">${escapeHtml(meta)}</span></div></div>`;
    }

    /** Draws or updates an indicator in place, so its animation does not restart on every update. */
    function showProgress(container, options) {
        const next = document.createElement('template');
        next.innerHTML = progressHtml(options);
        const fresh = next.content.firstElementChild;
        const old = container.querySelector(':scope > .mantis-progress');
        if (!old || old.className !== fresh.className) return container.replaceChildren(fresh);
        for (const part of ['label', 'value', 'detail', 'meta']) {
            old.querySelector(`.mantis-progress-${part}`).textContent = fresh.querySelector(`.mantis-progress-${part}`).textContent;
        }
        for (const part of ['.mantis-progress-track', '.mantis-progress-fill']) {
            for (const attr of fresh.querySelector(part).attributes) old.querySelector(part).setAttribute(attr.name, attr.value);
        }
    }

    const icon = (name, cls = '') => `<span class="material-symbols-outlined ${cls}" aria-hidden="true">${name}</span>`;
    const badge = (tone, text, title = '') => `<span class="sigma-badge ${tone}" ${title ? `title="${escapeHtml(title)}"` : ''}>${escapeHtml(text)}</span>`;
    // ---- Countries ----
    // The one place that turns a country into a flag. The SVG files are part of MANTIS (assets/flags, one file for each code below).
    const COUNTRY_CODES = new Set(`AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR
        CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU
        ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ
        MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI
        SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW`.split(/\s+/));
    // Spellings of the sources beside the English names of the browser. Same content as COUNTRY_ALIASES in backend/country_names.py, and more.
    const COUNTRY_ALIASES = `
        AE=uae|u.a.e.; AU=aus; BN=brunei_darussalam; BO=bolivia_(plurinational_state_of)|bolivia,_plurinational_state_of; BR=bra; CA=can;
        CD=congo,_the_democratic_republic_of_the|democratic_republic_of_the_congo; CG=republic_of_the_congo; CI=cote_d'ivoire|ivory_coast;
        CN=people's_republic_of_china|prc; CV=cape_verde; CZ=czech_republic; DE=deu; FM=micronesia,_federated_states_of; FR=fra;
        GB=uk|u.k.|great_britain|britain|england|united_kingdom_of_great_britain_and_northern_ireland|gbr; HK=hong_kong; ID=idn; IN=ind;
        IR=iran_(islamic_republic_of)|islamic_republic_of_iran|iran,_islamic_republic_of; JP=jpn;
        KP=korea_(democratic_people's_republic_of)|democratic_people's_republic_of_korea|dprk|korea,_democratic_people's_republic_of;
        KR=korea_(republic_of)|republic_of_korea|southkorea|rok|korea,_republic_of; KZ=kaz; LA=lao_people's_democratic_republic; MD=moldova,_republic_of;
        MK=north_macedonia,_republic_of|macedonia; MM=burma|myanmar; MO=macao|macau; MY=federation_of_malaysia|mys; NL=holland|the_netherlands; PH=phl;
        PS=palestinian_territory|state_of_palestine|palestine,_state_of|palestine; RU=russian_federation; SG=sgp; SY=syrian_arab_republic; SZ=swaziland;
        TH=tha; TL=east_timor; TR=turkey|turkiye|trq; TW=republic_of_china|chinese_taipei|taiwan,_province_of_china; TZ=tanzania,_united_republic_of;
        US=usa|u.s.|u.s.a.|united_states_of_america|america; VA=vatican|holy_see; VE=venezuela_(bolivarian_republic_of)|venezuela,_bolivarian_republic_of;
        VN=viet_nam;`;
    const regionNames = (() => { try { return new Intl.DisplayNames(['en'], { type: 'region' }); } catch { return null; } })();
    const countryKey = value => String(value).normalize('NFKD').replace(/[\u0300-\u036f]/g, '').replace(/\u2019/g, "'").toLowerCase().replace(/&/g, 'and').replace(/^the /, '').replace(/\s+/g, ' ').trim();
    let countryKeys = null;
    /** ISO 3166-1 alpha-2 code of a code, a name or "Name (CC)". Empty when the country is not known. */
    function countryCode(value) {
        const text = String(value ?? '').trim();
        if (!text || text.length > 80) return '';
        const stated = /^[a-z]{2}$/i.test(text) ? text : /\(([A-Z]{2})\)$/.exec(text)?.[1], code = (stated || '').toUpperCase().replace(/^UK$/, 'GB');
        if (stated) return COUNTRY_CODES.has(code) ? code : '';
        if (!countryKeys) {
            countryKeys = new Map([...COUNTRY_CODES].map(c => [countryKey(regionNames?.of(c) || c), c]));
            COUNTRY_ALIASES.replace(/\s+/g, '').split(';').filter(Boolean).forEach(entry => { const [c, names] = entry.split('='); names.split('|').forEach(name => countryKeys.set(countryKey(name.replace(/_/g, ' ')), c)); });
        }
        return countryKeys.get(countryKey(text)) || '';
    }
    /** Readable name: a code becomes the name of the country, any other text stays as the source wrote it. */
    const countryName = value => { const text = String(value ?? '').trim(), code = /^[a-z]{2}$/i.test(text) && countryCode(text); return code ? regionNames?.of(code) || code : text; };
    /** Only the flag, for places that show the name themselves. An unknown country gets a neutral symbol of the same size. */
    const flag = (value, large = false) => {
        const code = countryCode(value), size = large ? ' is-large' : '';
        return code ? `<img class="country-flag${size}" src="assets/flags/${code.toLowerCase()}.svg" alt="" width="20" height="15" loading="lazy">` : `<span class="country-flag is-unknown${size}" aria-hidden="true">${icon('public')}</span>`;
    };
    /** Flag and name as HTML. `code` helps when the source states it separately. Empty for an empty value. */
    const country = (value, code = '') => value || code ? `<span class="country">${flag(countryCode(code) || value)}${escapeHtml(countryName(value || code))}</span>` : '';
    /** Several countries, as a list or as "Name, Name". With `known`, a text that is no country stays without a symbol. */
    function countries(values, { known = false } = {}) {
        const parts = [].concat(values ?? []).flatMap(value => {
            const text = String(value ?? '').trim();
            if (!text || countryCode(text)) return text || [];
            const pieces = text.replace(/ and (\d+ more)$/, ', $1').split(/\s*[,;]\s*/).filter(Boolean), found = [];
            // "Korea, Republic of" is one country.
            for (let i = 0; i < pieces.length; i++) { const both = `${pieces[i]}, ${pieces[i + 1]}`; if (countryCode(both)) { found.push(both); i++; } else found.push(pieces[i]); }
            return found;
        });
        return parts.map(text => /^\d+ more$/.test(text) || known && !countryCode(text) ? escapeHtml(text) : country(text)).join(', ');
    }
    /** A location: the flag of the country, then city, region and country as text. */
    function place(parts, inCountry, code = '') {
        const text = [...new Set([...parts, countryName(inCountry || code)].map(v => String(v ?? '').trim()).filter(Boolean))].join(', ');
        return !text ? '' : inCountry || code ? `<span class="country">${flag(countryCode(code) || inCountry)}${escapeHtml(text)}</span>` : escapeHtml(text);
    }
    /** For a labelled fact: the value with flags when the label names countries, otherwise the escaped text. */
    const countryFact = (label, value) => /\bcountr(y|ies)\b/i.test(label) && /[a-z]{2}/i.test(String(value)) && !/^(not |none|no |unknown to|could not)/i.test(String(value)) ? countries(value) : escapeHtml(value);
    // Filters: browsers with customizable selects show the flags in the list and in the closed field, the others show the names.
    const countryOption = label => `${flag(String(label).replace(/ \([\d,.]+\)$/, ''))}${escapeHtml(label)}`;
    const COUNTRY_SELECT = '<button type="button"><selectedcontent></selectedcontent></button>';

    const shareText = (n, total) => !total ? '–' : n && n / total < 0.01 ? '<1%' : `${Math.round(n / total * 100)}%`;
    /** Rows with a bar: name left, value and share right. `attrs` turns a row into a button. */
    function rankList(rows, { name, attrs = () => '', max, denominator, share = r => shareText(r.count, denominator), width }) {
        const top = max || Math.max(1, ...rows.map(r => r.count));
        return `<div class="ri-rank">${rows.map(r => {
            const inner = `<span class="ri-rank-name">${name(r)}</span><span class="ri-rank-bar"><i style="width:${Math.max(1, (width ? width(r) : r.count / top) * 100)}%"></i></span><b>${Number(r.count).toLocaleString()}</b><em>${share(r)}</em>`, a = attrs(r);
            return a ? `<button type="button" class="ri-rank-row" ${a}>${inner}</button>` : `<div class="ri-rank-row">${inner}</div>`;
        }).join('')}</div>`;
    }
    const safeUrl = url => /^https?:\/\//i.test(String(url || '').trim()) ? String(url).trim() : '';

    /** Text of an HTML fragment. The fragment is parsed inertly: nothing in it runs or loads. */
    const plainText = html => new DOMParser().parseFromString(String(html ?? ''), 'text/html').body.textContent.replace(/\s+/g, ' ').trim();

    /** Readable local date. Accepts epoch seconds, ISO timestamps and date-only values. */
    function formatDate(value) {
        if (value === null || value === undefined || value === '') return '';
        const dateOnly = /^\d{4}-\d{2}-\d{2}$/.test(value);
        const date = typeof value === 'number' ? new Date(value * 1000) : new Date(dateOnly ? `${value}T00:00:00` : value);
        if (Number.isNaN(date.getTime())) return String(value);
        return date.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', ...(dateOnly ? {} : { hour: '2-digit', minute: '2-digit' }) });
    }

    /** Copies text, also on plain-HTTP pages where the clipboard API is missing. */
    async function copyText(text) {
        if (navigator.clipboard && window.isSecureContext) {
            try { await navigator.clipboard.writeText(text); return true; } catch (_) { /* use the fallback */ }
        }
        const area = Object.assign(document.createElement('textarea'), { value: text, readOnly: true });
        area.style.cssText = 'position:fixed;opacity:0';
        (document.querySelector('.mantis-modal.active') || document.body).appendChild(area);
        area.select();
        try { return document.execCommand('copy'); } catch (_) { return false; } finally { area.remove(); }
    }

    const STATE_ICONS = { loading: ['progress_activity', 'mantis-spin'], error: ['error'], search: ['search'], empty: ['inventory_2'] };
    /** Shared empty, loading, no-match and error states. */
    const stateHtml = (kind, title, text = '', action = '') => `<div class="hd-empty" role="status">${icon(...STATE_ICONS[kind])}<h3>${escapeHtml(title)}</h3>${text ? `<p>${escapeHtml(text)}</p>` : ''}${action ? `<p>${action}</p>` : ''}</div>`;

    /** Escape closes the dialog and Tab stays in it. Returns the function that ends this. */
    function keepFocus(overlay, close) {
        const onKey = event => {
            if (document.querySelector('.mantis-dialog-overlay.active') || !overlay.getClientRects().length) return;
            if (event.key === 'Escape') return close();
            if (event.key !== 'Tab') return;
            const items = [...overlay.querySelectorAll('button, a[href], input, select, textarea, summary, [tabindex]')].filter(el => el.tabIndex >= 0 && !el.matches(':disabled, [aria-disabled=true]') && el.getClientRects().length && getComputedStyle(el).visibility === 'visible');
            const edge = event.shiftKey ? items[0] : items[items.length - 1];
            if (document.activeElement === edge || !overlay.contains(document.activeElement)) { event.preventDefault(); items[event.shiftKey ? items.length - 1 : 0]?.focus(); }
        };
        document.addEventListener('keydown', onKey);
        return () => document.removeEventListener('keydown', onKey);
    }

    /** keepFocus for a window that stays in the page: the returned function also gives the focus back. */
    function holdFocus(overlay, close) {
        const back = document.activeElement, release = keepFocus(overlay, close);
        return () => { release(); if (back?.isConnected) back.focus(); };
    }

    /** Opens the shared dialog and returns its element. `guard` may return false to keep it open. */
    function openModal({ title, tag = '', body, footer = '', guard = null }) {
        document.querySelector('.mantis-modal')?.mantisClose(true);
        const back = document.activeElement;
        const overlay = document.createElement('div');
        overlay.className = 'mantis-modal active';
        overlay.innerHTML = `<div class="sigma-modal-box mantis-modal-box" role="dialog" aria-modal="true" aria-label="${escapeHtml(title)}">
            <div class="sigma-modal-topbar"><div class="sigma-modal-topbar-left"><h3>${escapeHtml(title)}</h3>${tag}</div>
                <button type="button" class="sigma-btn-close-modal" data-modal-close title="Close" aria-label="Close">${icon('close')}</button></div>
            <div class="mantis-modal-body dark-scroll">${body}</div>${footer ? `<div class="sigma-modal-footer">${footer}</div>` : ''}</div>`;
        const release = keepFocus(overlay, () => overlay.mantisClose());
        overlay.mantisClose = force => {
            if (!force && guard && guard() === false) return;
            release();
            overlay.remove();
            if (back?.isConnected) back.focus();
        };
        overlay.addEventListener('mousedown', event => { if (event.target === overlay) overlay.mantisClose(); });
        overlay.addEventListener('click', event => { if (event.target.closest('[data-modal-close]')) overlay.mantisClose(); });
        document.body.appendChild(overlay);
        (overlay.querySelector('[autofocus]') || overlay.querySelector('[data-modal-close]')).focus();
        return overlay;
    }

    // Markdown from outside sources: HTML in the text is shown as text, and the result is sanitized.
    let renderer;
    function markdown(source, { breaks = false, images = false } = {}) {
        if (!window.marked || !window.DOMPurify) return `<p class="mantis-plain">${escapeHtml(source)}</p>`;
        renderer ||= new window.marked.Marked({ gfm: true, renderer: { html: token => escapeHtml(typeof token === 'string' ? token : token.text || token.raw) } });
        const fragment = window.DOMPurify.sanitize(renderer.parse(String(source ?? ''), { breaks }), {
            RETURN_DOM_FRAGMENT: true, ALLOWED_URI_REGEXP: /^(?:https?:|mailto:|#)/i,
            ALLOWED_TAGS: ['p', 'br', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'ul', 'ol', 'li', 'strong', 'em', 'del', 'blockquote', 'pre', 'code', 'table', 'thead', 'tbody', 'tr', 'th', 'td', 'hr', 'a', 'input', ...(images ? ['img'] : [])],
            ALLOWED_ATTR: ['href', 'title', 'class', 'start', 'align', 'type', 'checked', 'disabled', ...(images ? ['src', 'alt'] : [])],
        });
        fragment.querySelectorAll('[class]').forEach(el => { if (!/^language-[\w-]{1,24}$/.test(el.className)) el.removeAttribute('class'); });
        fragment.querySelectorAll('input').forEach(el => { if (el.type === 'checkbox') el.disabled = true; else el.remove(); });
        fragment.querySelectorAll('a[href]').forEach(a => { a.target = '_blank'; a.rel = 'noopener noreferrer'; });
        // Only images inside the text are shown. An image on another website would tell that website who reads the text and when.
        fragment.querySelectorAll('img').forEach(img => {
            const src = img.getAttribute('src') || '', text = img.getAttribute('alt') || 'image';
            if (/^data:image\/(?:png|jpeg|gif|webp);base64,/i.test(src)) return;
            const note = fragment.ownerDocument.createElement(safeUrl(src) && !img.closest('a') ? 'a' : 'span');
            if (note.tagName === 'A') { note.href = safeUrl(src); note.target = '_blank'; note.rel = 'noopener noreferrer'; }
            note.textContent = `Image not loaded: ${text}`;
            img.replaceWith(note);
        });
        fragment.querySelectorAll('table').forEach(table => { const wrap = document.createElement('div'); wrap.className = 'mantis-md-table'; table.replaceWith(wrap); wrap.append(table); });
        const box = document.createElement('div');
        box.append(fragment);
        return box.innerHTML;
    }

    // ---- Action menus: <details class="hd-menu"> ----
    // The panel is placed in the window, so tables and cards do not cut it off.
    function menuHtml(items, label = 'More actions') {
        return `<details class="hd-menu"><summary class="sgm-icon-btn" title="${escapeHtml(label)}" aria-label="${escapeHtml(label)}">${icon('more_vert')}</summary><div class="hd-menu-items">${items}</div></details>`;
    }
    const closeMenus = keep => document.querySelectorAll('.hd-menu[open]').forEach(menu => { if (menu !== keep) menu.open = false; });
    document.addEventListener('toggle', event => {
        const menu = event.target;
        if (!menu.matches?.('.hd-menu') || !menu.open) return;
        closeMenus(menu);
        const button = menu.querySelector('summary').getBoundingClientRect(), items = menu.querySelector('.hd-menu-items');
        const below = button.bottom + 6 + items.offsetHeight <= window.innerHeight;
        items.style.top = `${Math.max(8, below ? button.bottom + 6 : button.top - 6 - items.offsetHeight)}px`;
        items.style.left = `${Math.max(8, Math.min(button.right - items.offsetWidth, window.innerWidth - items.offsetWidth - 8))}px`;
    }, true);
    document.addEventListener('click', event => {
        const menu = event.target.closest?.('.hd-menu');
        closeMenus(menu && !event.target.closest('.hd-menu-items button, .hd-menu-items a') ? menu : null);
    });
    document.addEventListener('scroll', event => { if (!event.target.closest?.('.hd-menu-items')) closeMenus(); }, true);
    window.addEventListener('resize', () => closeMenus());
    document.addEventListener('keydown', event => {
        const open = document.querySelector('.hd-menu[open]');
        if (!open) return;
        if (event.key === 'Escape') { event.stopPropagation(); open.open = false; open.querySelector('summary').focus(); }
        else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
            const items = [...open.querySelectorAll('.hd-menu-items button:not(:disabled), .hd-menu-items a')], at = items.indexOf(document.activeElement);
            if (items.length) { event.preventDefault(); items[(at + (event.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length].focus(); }
        }
    }, true);

    // ---- Searchable multi-select ----
    // options: [{ value, label, count }]. Nothing selected means everything.
    function multiSelect(container, { label, options, selected = [], onChange }) {
        const chosen = new Set(selected.filter(v => options.some(o => o.value === v)));
        container.innerHTML = `<details class="mantis-multi"><summary class="sigma-filter-select"><span></span>${icon('keyboard_arrow_down')}</summary>
            <div class="mantis-multi-panel"><input type="text" class="hd-input" placeholder="Search" aria-label="Search ${escapeHtml(label)}">
                <div class="mantis-multi-list dark-scroll">${options.map(o => `<label data-text="${escapeHtml(o.label.toLowerCase())}"><input type="checkbox" value="${escapeHtml(o.value)}" ${chosen.has(o.value) ? 'checked' : ''}>
                    <span>${escapeHtml(o.label)}</span>${o.count === undefined ? '' : `<small>${Number(o.count).toLocaleString()}</small>`}</label>`).join('') || '<p class="hd-muted">Nothing to choose from</p>'}</div>
                <button type="button" class="sigma-btn-secondary hd-small">Clear selection</button></div></details>`;
        const box = container.firstElementChild, text = box.querySelector('summary > span'), search = box.querySelector('.hd-input'), clear = box.querySelector('button');
        const show = () => {
            text.textContent = chosen.size === 0 ? `All ${label}` : chosen.size === 1 ? options.find(o => chosen.has(o.value)).label : `${chosen.size} ${label}`;
            clear.disabled = !chosen.size;
        };
        box.addEventListener('toggle', () => { if (box.open) search.focus(); });
        search.addEventListener('input', () => box.querySelectorAll('[data-text]').forEach(row => { row.hidden = !row.dataset.text.includes(search.value.trim().toLowerCase()); }));
        box.addEventListener('change', event => {
            if (event.target.type !== 'checkbox') return;
            if (event.target.checked) chosen.add(event.target.value); else chosen.delete(event.target.value);
            show(); onChange([...chosen]);
        });
        clear.addEventListener('click', () => { chosen.clear(); box.querySelectorAll('input:checked').forEach(i => { i.checked = false; }); show(); onChange([]); });
        box.addEventListener('keydown', event => { if (event.key === 'Escape') { box.open = false; box.querySelector('summary').focus(); } });
        show();
    }
    /** Enter and Space press every element with role="button", as they press a native button. A page that handles the keys itself comes first. */
    window.addEventListener('keydown', event => {
        const el = event.target;
        if ((event.key !== 'Enter' && event.key !== ' ') || event.defaultPrevented || event.ctrlKey || event.altKey || event.metaKey || el.tagName === 'BUTTON' || !el.matches?.('[role="button"][tabindex="0"]') || typeof el.click !== 'function') return;
        event.preventDefault();
        if (!event.repeat) el.click();
    });
    document.addEventListener('click', event => document.querySelectorAll('.mantis-multi[open]').forEach(box => { if (!box.contains(event.target)) box.open = false; }));

    async function getJson(url, options) {
        let res;
        try { res = await fetch(`${typeof API_BASE === 'string' ? API_BASE : ''}${url}`, options); } catch { throw new Error('MANTIS could not be reached.'); }
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw Object.assign(new Error(typeof body.detail === 'string' ? body.detail : `The request failed (HTTP ${res.status}).`), { status: res.status });
        return body;
    }
    // cards: [[element id, label, action]]. A card with an action is a button (data-stat).
    const statCards = cards => `<div class="sigma-stats-grid tgm-stats">${cards.map(([id, label, action]) => {
        const inner = `<span class="info"><h4>${escapeHtml(label)}</h4><p class="number" id="${id}">–</p></span>`;
        return action ? `<button type="button" class="sigma-stat-card" data-stat="${action}">${inner}</button>` : `<div class="sigma-stat-card">${inner}</div>`;
    }).join('')}</div>`;

    let confirmed = [], shareable = new Set();
    const sourceName = v => String(v || '').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '');
    // The same sources as AI_UNCONFIRMED in ai_provider_normalizers.py, by ID and by label.
    const AI_UNCONFIRMED = /^(virus ?total|alienvault|otx|abuse ?ipdb|greynoise|shodan|pulsedive|threatbook|hybrid[- _]analysis|triage|malshare|github|sans|malware[._ ]news|threatfox|malware ?bazaar|yaraify|x[ _]monitor|cti[ _]article|cti_mentions|local rss|rss_intel|local yara|yara_forge)/i;
    window.MantisUtils = {
        getJson, statCards,
        /** Sources that the administrator confirmed for AI services (MANTIS_AI_TERMS_CONFIRMED). Until the page knows them, nothing is confirmed. */
        setAiConfirmed: names => { confirmed = names.filter(Boolean).map(n => String(n).toLowerCase()); },
        /** Sources whose records may leave MANTIS as a file or a copy, by ID and by label. The server decides, separately from AI. Until the page knows them, none may. */
        setExportAllowed: names => { shareable = new Set(names.filter(Boolean).map(sourceName)); },
        mayExport: name => shareable.has(sourceName(name)),
        /** Providers whose terms do not clearly allow AI services. Mark their records with data-ai-withheld. The first list can never be confirmed. */
        aiWithheld: name => AI_UNCONFIRMED.test(name || '') && !confirmed.some(c => String(name).toLowerCase().startsWith(c)) || /^(kaspersky|crowdstrike(_intel| (falcon )?intelligence| indicator)|recorded_future_intel|securitytrails|gti$|google threat intelligence( (assessment|relations))?|opendir hunt|fofa|zoomeye|netlas|leakix|silent ?push|validin|censys|dnsdumpster|driftnet|etugen|phishstats|openphish|orkl|threatcluster|threat ?actor ?usernames|crt\.sh|ripestat|ransom ?look|ransomware\.live|ransomware monitor yara|twitter|tweetfeed|misp( intelligence| instance)?$|urlscan|urlhaus|internet archive|wayback|archive$|common ?crawl)/i.test(name || ''),
        markdown, menuHtml, multiSelect, flag, country, countries, countryCode, countryName, countryFact, countryOption, COUNTRY_SELECT, place, rankList, shareText,
        icon, badge, safeUrl, plainText, formatDate, copyText, stateHtml, openModal, keepFocus, holdFocus,
        progressHtml,
        showProgress,
        escapeHtml,
        defangIoc,
        formatBytes,
        yaraDisplayName,
        yaraRightsHtml,
    };
})();

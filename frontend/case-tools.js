// Case Manager parts that other modules use too: case search, Add to Case, indicator editor and bulk import.
(function () {
    const { escapeHtml: esc, icon, badge, formatDate, openModal, stateHtml, safeUrl } = window.MantisUtils;
    const TYPES = { ip: 'IP address', domain: 'Domain', url: 'URL', md5: 'MD5', sha1: 'SHA-1', sha256: 'SHA-256', email: 'Email address', filename: 'Filename', mutex: 'Mutex', registry: 'Registry key', other: 'Other' };
    const ASSESSMENTS = ['Unknown', 'Malicious', 'Suspicious', 'Benign'], CONFIDENCE = ['Low', 'Medium', 'High'], STATUSES = ['Open', 'Investigating', 'Closed'];
    const TONE = { Malicious: 'critical', Suspicious: 'medium', Benign: 'valid', Unknown: 'neutral', Open: 'low', Investigating: 'medium', Closed: 'neutral' };
    const number = value => Number(value).toLocaleString();
    const plural = (n, one, many = `${one}s`) => `${number(n)} ${Number(n) === 1 ? one : many}`;
    const button = (label, glyph, attrs = '', kind = 'secondary') => `<button type="button" class="sigma-btn-${kind}" ${attrs}>${glyph ? icon(glyph) : ''} ${esc(label)}</button>`;
    const options = (values, chosen, label = v => v) => values.map(v => `<option value="${esc(v)}" ${v === chosen ? 'selected' : ''}>${esc(label(v))}</option>`).join('');
    const state = value => badge(TONE[value] || 'neutral', value);
    const toast = (text, kind = 'success') => window.showNotification?.(text, kind);

    async function api(path, method = 'GET', body) {
        let response;
        try {
            response = await fetch(`/api/ti${path}`, { method, credentials: 'same-origin', ...(body instanceof FormData ? { body } : body === undefined ? {} : { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }) });
        } catch { throw new Error('MANTIS could not be reached. Check that it is running, then try again.'); }
        const data = await response.json().catch(() => ({}));
        if (response.ok) return data;
        const problem = new Error(typeof data.detail === 'string' ? data.detail : `The request failed (HTTP ${response.status}).`);
        problem.status = response.status;
        problem.code = response.headers.get('X-MANTIS-Code') || '';
        throw problem;
    }
    const showError = (modal, text) => { const box = modal.querySelector('.cm-error'); if (!box) return toast(text, 'error'); box.hidden = !text; box.textContent = text; if (text) box.scrollIntoView({ block: 'nearest' }); };
    /** Runs a dialog action once at a time and keeps what was typed when it fails. */
    async function submit(modal, control, work) {
        if (control.disabled) return;
        const label = control.innerHTML;
        control.disabled = true;
        control.innerHTML = `${icon('progress_activity', 'mantis-spin')} ${esc(control.textContent.trim())}`;
        showError(modal, '');
        try { return await work(); } catch (error) { if (modal.isConnected) showError(modal, error.message); } finally { control.disabled = false; control.innerHTML = label; }
    }
    /** Repeats a save after the analyst confirms that the same text of another type is a different indicator. */
    async function confirmType(save) {
        try { return await save(false); } catch (error) {
            if (error.code !== 'type-exists') throw error;
            if (!await window.mantisConfirm({ title: 'Same value, different type', message: `${error.message} Save it as a separate indicator?`, confirmText: 'Save Separately' })) return null;
            return save(true);
        }
    }

    // ---- Search field for one record ----
    let pressed = false;
    document.addEventListener('pointerdown', () => { pressed = true; }, true);
    ['pointerup', 'pointercancel'].forEach(type => document.addEventListener(type, () => { pressed = false; }, true));
    function searchSelect(box, { placeholder, label, find, row, text, empty, onChange, value = null }) {
        let chosen = value, results = [], request = 0, timer = 0, at = -1;
        const id = `cm-list-${Math.random().toString(36).slice(2)}`;
        box.classList.add('cm-select');
        box.innerHTML = `<div class="sigma-search-wrap">${icon('search')}<input type="text" class="sigma-search-input" role="combobox" aria-expanded="false" aria-autocomplete="list" aria-controls="${id}" aria-label="${esc(label)}" placeholder="${esc(placeholder)}" autocomplete="off" value="${esc(value ? text(value) : '')}">
            <button type="button" class="cm-clear" title="Clear" aria-label="Clear" ${value ? '' : 'hidden'}>${icon('close')}</button></div><div class="cm-options dark-scroll" id="${id}" role="listbox" tabindex="-1" hidden></div>`;
        const input = box.querySelector('input'), list = box.querySelector('.cm-options'), clear = box.querySelector('.cm-clear');
        const show = on => { list.hidden = !on; input.setAttribute('aria-expanded', String(on)); };
        const choose = item => { chosen = item; input.value = item ? text(item) : ''; clear.hidden = !item; show(false); onChange?.(item); };
        async function load() {
            const current = ++request;
            show(true);
            if (!results.length) list.innerHTML = `<p class="hd-muted">${icon('progress_activity', 'mantis-spin')} Searching</p>`;
            try {
                const found = await find(chosen ? '' : input.value.trim());
                if (current !== request) return;
                results = found.items; at = -1;
                list.innerHTML = results.map((item, i) => `<button type="button" role="option" id="${id}-${i}" data-at="${i}" tabindex="-1">${row(item)}</button>`).join('') + (found.total > results.length ? `<p class="hd-muted">${number(found.total - results.length)} more. Type to narrow the list.</p>` : results.length ? '' : `<p class="hd-muted">${esc(empty)}</p>`);
            } catch (error) { if (current === request) { results = []; list.innerHTML = `<p class="hd-muted">${esc(error.message)}</p>`; } }
        }
        input.addEventListener('focus', load);
        input.addEventListener('click', () => { if (list.hidden) load(); });
        input.addEventListener('input', () => { if (chosen) { chosen = null; clear.hidden = true; onChange?.(null); } clearTimeout(timer); timer = setTimeout(load, 250); });
        input.addEventListener('keydown', event => {
            if (event.key === 'Escape' && !list.hidden) { event.stopPropagation(); show(false); }
            else if (event.key === 'Enter') { event.preventDefault(); if (!list.hidden && results[at]) choose(results[at]); }
            else if (['ArrowDown', 'ArrowUp'].includes(event.key) && results.length) {
                event.preventDefault(); show(true);
                at = (at + (event.key === 'ArrowDown' ? 1 : -1) + results.length) % results.length;
                list.querySelectorAll('[role=option]').forEach((el, i) => { el.classList.toggle('active', i === at); el.setAttribute('aria-selected', String(i === at)); if (i === at) el.scrollIntoView({ block: 'nearest' }); });
                input.setAttribute('aria-activedescendant', `${id}-${at}`);
            }
        });
        list.addEventListener('mousedown', event => event.preventDefault());
        list.addEventListener('click', event => { const el = event.target.closest('[data-at]'); if (el) choose(results[el.dataset.at]); });
        clear.addEventListener('click', () => { choose(null); input.focus(); });
        // Closing the list moves the controls below it. While the mouse button is down, wait for the release, or the click misses its target.
        const leave = () => setTimeout(() => { if (document.activeElement !== input) show(false); });
        input.addEventListener('blur', () => { if (pressed) document.addEventListener('pointerup', leave, { once: true }); else leave(); });
        return { get value() { return chosen; }, input, reset: () => choose(null) };
    }
    const caseSelect = (box, { exclude = 0, ...more } = {}) => searchSelect(box, {
        placeholder: 'Search case ID, name or linked indicator', label: 'Search cases', empty: 'No case matches.', text: c => `${c.case_id} ${c.name}`,
        row: c => `<span class="cm-option"><strong>${esc(c.name)}</strong><small class="hd-mono">${esc(c.case_id)}</small></span>${state(c.status)}`,
        find: async q => { const d = await api(`/cases?${new URLSearchParams({ q, limit: 20 })}`); return { items: d.items.filter(c => c.id !== exclude), total: d.total - d.items.some(c => c.id === exclude) }; }, ...more });

    // ---- Tags as removable chips ----
    function tagInput(box, values = [], suggestions = []) {
        let tags = [...values];
        box.classList.add('cm-tags', 'hd-input');
        const id = `cm-tags-${Math.random().toString(36).slice(2)}`;
        box.innerHTML = `<span class="mantis-chips"></span><input type="text" aria-label="Add a tag" placeholder="Type a tag and press Enter" list="${id}" autocomplete="off" maxlength="200"><datalist id="${id}">${suggestions.map(t => `<option value="${esc(t)}"></option>`).join('')}</datalist>`;
        const list = box.querySelector('.mantis-chips'), input = box.querySelector('input');
        const draw = () => { list.innerHTML = tags.map((t, i) => `<span class="mantis-chip">${esc(t)}<button type="button" data-remove="${i}" title="Remove tag" aria-label="Remove tag ${esc(t)}">${icon('close')}</button></span>`).join(''); };
        const add = () => { for (const tag of input.value.split(',').map(t => t.trim()).filter(Boolean)) if (!tags.some(t => t.toLowerCase() === tag.toLowerCase())) tags.push(tag); input.value = ''; draw(); };
        input.addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ',') { event.preventDefault(); add(); } else if (event.key === 'Backspace' && !input.value && tags.length) { tags.pop(); draw(); } });
        input.addEventListener('blur', add);
        box.addEventListener('click', event => { const el = event.target.closest('[data-remove]'); if (el) { tags.splice(Number(el.dataset.remove), 1); draw(); } else input.focus(); });
        draw();
        return { get value() { add(); return [...tags]; } };
    }

    // ---- Add to Case ----
    /**
     * Opens the shared dialog. `items`: [{ label, detail, part: 'iocs' | 'evidence' | 'samples', data, checked }].
     * `extra` is sent as it is (a Binary Lab analysis or a visualization). `open` is the case tab to show afterwards, `current` the case that is already chosen.
     */
    function addToCase({ title = 'Add to Case', items = [], extra = {}, summary = '', notice = '', open = 'overview', current = null, onOpen, onDone, send = body => api('/add', 'POST', body) }) {
        const several = items.length > 1;
        const modal = openModal({ title, body: `<div class="cm-form">
            <section class="cm-field"><span class="cm-label">Selected intelligence</span>${summary}${items.length ? `<div class="cm-pick dark-scroll">${items.map((item, i) => `<label class="cm-pick-row">${several ? `<input type="checkbox" data-item="${i}" ${item.checked === false ? '' : 'checked'}>` : ''}<span class="cm-option"><strong class="${['evidence', 'findings'].includes(item.part) ? '' : 'hd-mono'}">${esc(item.label)}</strong><small>${esc(item.detail || '')}</small></span></label>`).join('')}</div>` : ''}${notice ? `<p class="hd-muted">${esc(notice)}</p>` : ''}</section>
            <section class="cm-field"><div class="mantis-tabs ti-switch" role="group" aria-label="Destination"><button type="button" class="active" data-target="existing" aria-pressed="true">${icon('folder_open')} Existing case</button><button type="button" data-target="new" aria-pressed="false">${icon('add')} New case</button></div>
                <div data-pane="existing"></div><div data-pane="new" hidden><label class="cm-field"><span class="cm-label">Case name</span><input type="text" class="hd-input" name="name" maxlength="200"></label><label class="cm-field"><span class="cm-label">Description <small>Optional</small></span><textarea class="hd-input" name="description" rows="2" maxlength="10000"></textarea></label></div></section>
            <label class="cm-field"><span class="cm-label">Context for this case <small>Optional</small></span><textarea class="hd-input" name="note" rows="3" maxlength="5000" placeholder="Why this matters for the investigation"></textarea></label>
            <p class="hd-alert error cm-error" role="alert" hidden></p></div>`,
            footer: `${button('Cancel', '', 'data-modal-close')}${button('Add to Case', 'add', 'data-save', 'primary')}` });
        const picker = caseSelect(modal.querySelector('[data-pane="existing"]'), { value: current });
        let target = 'existing';
        picker.input.focus();
        modal.addEventListener('click', event => {
            const el = event.target.closest('[data-target]');
            if (!el) return;
            target = el.dataset.target;
            modal.querySelectorAll('[data-target]').forEach(b => { b.classList.toggle('active', b === el); b.setAttribute('aria-pressed', String(b === el)); });
            modal.querySelectorAll('[data-pane]').forEach(p => { p.hidden = p.dataset.pane !== target; });
            modal.querySelector(`[data-pane="${target}"] input`).focus();
        });
        modal.querySelector('[data-save]').addEventListener('click', event => submit(modal, event.currentTarget, async () => {
            const field = name => modal.querySelector(`[name="${name}"]`).value.trim();
            if (target === 'existing' && !picker.value) throw new Error('Select a case first.');
            if (target === 'new' && !field('name')) throw new Error('Enter a name for the new case.');
            const chosen = items.filter((_, i) => !several || modal.querySelector(`[data-item="${i}"]`).checked);
            if (!chosen.length && !Object.keys(extra).length) throw new Error('Select at least one record.');
            const body = { ...extra, note: field('note'), ...(target === 'existing' ? { case_id: picker.value.id } : { name: field('name'), description: field('description') }) };
            for (const item of chosen) (body[item.part] ||= []).push(item.data);
            const result = await confirmType(allow => send(allow ? { ...body, iocs: body.iocs.map(i => ({ ...i, allow_other_type: true })) } : body));
            if (!result || !modal.isConnected) return;
            const added = Object.values(result.added).reduce((a, b) => a + b, 0);
            modal.querySelector('h3').textContent = added ? 'Added to case' : 'Already in this case';
            modal.querySelector('.mantis-modal-body').innerHTML = `<div class="hd-empty" role="status">${icon('check_circle')}<h3>${esc(result.name)}</h3><p class="hd-mono">${esc(result.case_id)}</p><p>${added ? `${plural(added, 'record')} added.` : 'Nothing was changed.'}${result.already && added ? ` ${plural(result.already, 'record')} ${result.already === 1 ? 'was' : 'were'} already there.` : ''}</p></div>`;
            modal.querySelector('.sigma-modal-footer').innerHTML = `${button('Close', '', 'data-modal-close')}${button('Open Case', 'folder_open', 'data-open', 'primary')}`;
            modal.querySelector('[data-open]').addEventListener('click', () => { modal.mantisClose(true); onOpen?.(); window.tiCases.openCase(result.id, open); });
            modal.querySelector('[data-open]').focus();
            window.tiCases?.changed(result.id);
            onDone?.(result);
        }));
        return modal;
    }
    const iocItem = (value, detail = '', data = {}) => ({ part: 'iocs', label: value, detail, data: { value, ...data } });
    const evidenceItem = data => ({ part: 'evidence', label: data.title, detail: [data.source, data.published_at && formatDate(String(data.published_at).slice(0, 10))].filter(Boolean).join(', '), data: { ...data, collected_at: data.collected_at || new Date().toISOString(), url: safeUrl(data.url) ? data.url : '' } });

    // ---- Indicator editor ----
    const DAY = value => String(value || '').slice(0, 10);
    /** `ioc` edits the shared record. `caseInfo` ({ id, case_id, name }) also links a new or existing indicator to that case. */
    function editIndicator({ ioc = null, caseInfo = null, value = '', replace = null, onSaved }) {
        const locked = ioc && ioc.related_cases?.length > 1, title = replace ? 'Replace Indicator' : ioc ? 'Edit Indicator' : caseInfo ? 'Add Indicator to Case' : 'New Indicator';
        const modal = openModal({ title, tag: caseInfo ? `<span class="hd-muted hd-mono">${esc(caseInfo.case_id)}</span>` : '', body: `<form class="cm-form" novalidate>
            ${replace ? `<p class="hd-alert">${icon('info')} <span>This case will use the corrected indicator instead of <span class="hd-mono">${esc(replace.value)}</span>. The old record, its assessment and its other cases are not changed. The case note moves to the new indicator.</span></p>` : ''}
            <label class="cm-field"><span class="cm-label">Indicator</span><input type="text" class="hd-input hd-mono" name="value" maxlength="2048" autocomplete="off" spellcheck="false" placeholder="IP address, domain, URL, hash, email or filename" value="${esc(ioc?.value || value)}" ${locked ? 'readonly' : ''} ${ioc ? '' : 'autofocus'}></label>
            <div class="cm-detected" aria-live="polite">${locked ? `<p class="hd-muted">${icon('info')} ${number(ioc.related_cases.length)} cases use this indicator, so its value and type cannot be changed. To correct it in one case, choose Replace Indicator in that case.</p>` : ''}</div>
            <label class="cm-field"><span class="cm-label">Type</span><select class="sigma-filter-select" name="type" ${locked ? 'disabled' : ''}>${ioc ? '' : '<option value="auto">Detect automatically</option>'}${options(Object.keys(TYPES), ioc?.type, t => TYPES[t])}</select></label>
            <div data-meta ${replace ? 'hidden' : ''}><div class="cm-pair"><label class="cm-field"><span class="cm-label">Assessment</span><select class="sigma-filter-select" name="assessment">${options(ASSESSMENTS, ioc?.assessment)}</select></label>
                <label class="cm-field"><span class="cm-label">Confidence</span><select class="sigma-filter-select" name="confidence">${options(CONFIDENCE, ioc?.confidence)}</select></label></div>
            <label class="cm-field"><span class="cm-label">Description <small>Shared by all cases</small></span><textarea class="hd-input" name="description" rows="3" maxlength="10000">${esc(ioc?.description || '')}</textarea></label>
            <details class="sigma-panel hd-fold"><summary>${icon('chevron_right', 'hd-fold-caret')}<strong>Additional Metadata</strong></summary><div class="cm-pair"><label class="cm-field"><span class="cm-label">First seen</span><input type="date" class="hd-input" name="first_seen" value="${esc(DAY(ioc?.first_seen))}"></label><label class="cm-field"><span class="cm-label">Last seen</span><input type="date" class="hd-input" name="last_seen" value="${esc(DAY(ioc?.last_seen))}"></label></div>
                <div class="cm-field"><span class="cm-label">Tags</span><div data-tags></div></div><label class="cm-field"><span class="cm-label">References <small>One per line</small></span><textarea class="hd-input" name="references" rows="3">${esc((ioc?.references || []).join('\n'))}</textarea></label></details></div>
            ${caseInfo && !replace ? '<label class="cm-field"><span class="cm-label">Context in this case <small>Optional, not shared with other cases</small></span><textarea class="hd-input" name="note" rows="2" maxlength="5000"></textarea></label>' : ''}
            <p class="hd-alert error cm-error" role="alert" hidden></p></form>`,
            footer: `${button('Cancel', '', 'data-modal-close')}${button(replace ? 'Replace' : ioc ? 'Save Changes' : caseInfo ? 'Add to Case' : 'Create Indicator', '', 'data-save', 'primary')}` });
        const form = modal.querySelector('form'), field = name => form.elements[name], detected = modal.querySelector('.cm-detected'), save = modal.querySelector('[data-save]'), meta = modal.querySelector('[data-meta]');
        const tags = tagInput(modal.querySelector('[data-tags]'), ioc?.tags);
        let match = null, request = 0, timer = 0;
        async function inspect() {
            const current = ++request, text = field('value').value.trim();
            if (!text) { match = null; detected.innerHTML = ''; return; }
            let found;
            try { found = await api('/iocs/inspect', 'POST', { value: text, type: field('type').value }); } catch { return; }
            if (current !== request || !modal.isConnected) return;
            match = found.match && found.match.id !== ioc?.id ? found.match : null;
            detected.innerHTML = found.error ? `<p class="hd-alert warn">${icon('warning')} <span>${esc(found.error)}${found.candidates.length ? `<span class="cm-choices">${found.candidates.map(t => button(TYPES[t], '', `data-type="${esc(t)}"`)).join('')}</span>` : ''}</span></p>`
                : `<p class="hd-muted">${icon('check')} ${esc(TYPES[found.type])}${found.canonical !== text ? `, saved as <span class="hd-mono">${esc(found.canonical)}</span>` : ''}</p>${match ? `<div class="sigma-panel cm-match"><div class="hd-action-row"><strong>Already in the registry</strong><span>${state(match.assessment)} ${esc(match.confidence)} confidence</span></div><p class="hd-mono">${esc(match.value)}</p>${match.description ? `<p>${esc(match.description)}</p>` : ''}<p class="hd-muted">Linked to ${plural(match.related_cases.length, 'case')}. ${ioc ? 'Choose another value.' : caseInfo ? 'The existing record is linked and its assessment stays as it is.' : 'Open it to change its assessment or link it to a case.'}</p></div>` : ''}`;
            if (ioc) return;
            if (!replace) meta.hidden = !!match;
            save.textContent = replace ? 'Replace' : match ? (caseInfo ? 'Link Existing Indicator' : 'Open Indicator') : caseInfo ? 'Add to Case' : 'Create Indicator';
        }
        const later = () => { clearTimeout(timer); request++; timer = setTimeout(inspect, 300); };
        field('value').addEventListener('input', later);
        field('type').addEventListener('change', inspect);
        detected.addEventListener('click', event => { const el = event.target.closest('[data-type]'); if (el) { field('type').value = el.dataset.type; inspect(); } });
        form.addEventListener('submit', event => { event.preventDefault(); save.click(); });
        if (!ioc && value) inspect();
        save.addEventListener('click', () => submit(modal, save, async () => {
            const text = field('value').value.trim(), date = name => { const now = field(name).value; return now && now === DAY(ioc?.[name]) ? ioc[name] : now || null; };
            if (!text) { field('value').focus(); throw new Error('Enter an indicator.'); }
            clearTimeout(timer);
            if (!locked) await inspect();
            if (match && !ioc && !caseInfo) { modal.mantisClose(true); return window.tiCases.openIndicator(match.id); }
            const body = { value: text, type: field('type').value, assessment: field('assessment').value, confidence: field('confidence').value, description: field('description').value.trim(), first_seen: date('first_seen'), last_seen: date('last_seen'),
                tags: tags.value, references: field('references').value.split('\n').map(s => s.trim()).filter(Boolean) };
            const note = field('note')?.value.trim();
            const result = await confirmType(allow => {
                const more = { ...body, allow_other_type: allow };
                if (replace) return api(`/cases/${caseInfo.id}/iocs/${replace.id}/replace`, 'POST', more);
                if (ioc) return api(`/iocs/${ioc.id}`, 'PUT', { ...more, expected: Object.fromEntries(['value', 'type', 'description', 'assessment', 'confidence', 'first_seen', 'last_seen', 'tags', 'references'].map(k => [k, ioc[k]])) });
                if (caseInfo) return api(`/cases/${caseInfo.id}/iocs`, 'POST', match ? { ioc_id: match.id, note } : { ...more, note });
                return api('/iocs', 'POST', more);
            });
            if (!result) return;
            modal.mantisClose(true);
            toast(replace ? 'Indicator replaced in this case' : ioc ? 'Indicator saved' : caseInfo ? 'Indicator linked to the case' : 'Indicator created');
            onSaved?.(result);
        }));
        return modal;
    }
    /** Links an indicator that is already in the registry. */
    function linkIndicator({ caseInfo, ioc = null, onSaved }) {
        const modal = openModal({ title: ioc ? 'Link to Case' : 'Link Existing Indicator', body: `<div class="cm-form">${ioc ? `<p class="hd-mono cm-break">${esc(ioc.value)}</p>` : ''}<div class="cm-field"><span class="cm-label">${ioc ? 'Case' : 'Indicator'}</span><div data-select></div></div>
            <label class="cm-field"><span class="cm-label">Context in this case <small>Optional</small></span><textarea class="hd-input" name="note" rows="3" maxlength="5000"></textarea></label><p class="hd-muted">The shared assessment and description are not changed.</p><p class="hd-alert error cm-error" role="alert" hidden></p></div>`,
            footer: `${button('Cancel', '', 'data-modal-close')}${button('Link', 'link', 'data-save', 'primary')}` });
        const box = modal.querySelector('[data-select]');
        const picker = ioc ? caseSelect(box) : searchSelect(box, { placeholder: 'Search the IOC Registry', label: 'Search indicators', empty: 'No indicator matches.', text: i => i.value,
            row: i => `<span class="cm-option"><strong class="hd-mono">${esc(i.value)}</strong><small>${esc(TYPES[i.type] || i.type)}, ${plural(i.case_count, 'case')}</small></span>${state(i.assessment)}`, find: q => api(`/iocs?${new URLSearchParams({ q, limit: 20 })}`) });
        picker.input.focus();
        modal.querySelector('[data-save]').addEventListener('click', event => submit(modal, event.currentTarget, async () => {
            if (!picker.value) throw new Error(ioc ? 'Select a case first.' : 'Select an indicator first.');
            await api(`/cases/${ioc ? picker.value.id : caseInfo.id}/iocs`, 'POST', { ioc_id: (ioc || picker.value).id, note: modal.querySelector('[name="note"]').value.trim() });
            modal.mantisClose(true);
            toast('Indicator linked to the case');
            onSaved?.();
        }));
    }

    // ---- Bulk import ----
    const RESULT = { new: ['New', 'valid'], existing: ['Already in registry', 'neutral'], duplicate: ['Repeated entry', 'neutral'], ambiguous: ['Type unclear', 'medium'], invalid: ['Not accepted', 'critical'] };
    function importIndicators({ caseInfo = null, onDone }) {
        const modal = openModal({ title: caseInfo ? 'Bulk Add Indicators' : 'Import Indicators', tag: caseInfo ? `<span class="hd-muted hd-mono">${esc(caseInfo.case_id)}</span>` : '', body: '', footer: '<span></span>' });
        modal.classList.add('mantis-modal-wide');
        const body = modal.querySelector('.mantis-modal-body'), foot = modal.querySelector('.sigma-modal-footer');
        let text = '', file = null, as = '', shown = '';
        const form = preview => { const data = new FormData(); data.set('text', text); if (file) data.set('file', file); if (caseInfo) data.set('case_id', caseInfo.id); data.set('ambiguous_as', as); data.set('preview', preview); return data; };
        function input() {
            body.innerHTML = `<div class="cm-form"><label class="cm-field"><span class="cm-label">Indicators <small>One per line, at most 5,000</small></span><textarea class="hd-input hd-mono" name="text" rows="10" spellcheck="false" placeholder="192.0.2.10&#10;example.com&#10;hxxps://example[.]com/path">${esc(text)}</textarea></label>
                <label class="cm-field"><span class="cm-label">Or a TXT or CSV file <small>At most 2 MB. A CSV is read from its indicator column, or from the first column.</small></span><input type="file" class="hd-input" name="file" accept=".txt,.csv"></label>${file ? `<p class="hd-muted">Selected: ${esc(file.name)}</p>` : ''}
                <p class="hd-muted">Defanged indicators are recognized. The next step shows every entry before anything is saved.</p><p class="hd-alert error cm-error" role="alert" hidden></p></div>`;
            foot.innerHTML = `${button('Cancel', '', 'data-modal-close')}${button('Check Entries', 'checklist', 'data-check', 'primary')}`;
            body.querySelector('textarea').focus();
            foot.querySelector('[data-check]').addEventListener('click', event => {
                text = body.querySelector('textarea').value; file = body.querySelector('[type=file]').files[0] || file;
                submit(modal, event.currentTarget, async () => { if (!text.trim() && !file) throw new Error('Enter indicators or choose a file.'); const result = await api('/iocs/import', 'POST', form(true)); if (modal.isConnected) review(result); });
            });
        }
        function rows(result) {
            const list = result.rows.filter(r => !shown || r.status === shown);
            return `<div class="hd-table-wrap cm-scroll dark-scroll"><table class="hd-table"><thead><tr><th>Entry</th><th>Type</th><th>Result</th><th>Details</th></tr></thead><tbody>${list.slice(0, 200).map(r => `<tr><td><span class="hd-mono cm-break">${esc(r.value)}</span></td><td>${esc(TYPES[r.type] || '')}</td><td>${badge(RESULT[r.status][1], RESULT[r.status][0])}</td><td class="cm-wrap">${esc(r.reason || (r.status === 'existing' ? `${r.linked ? 'Already linked to this case. ' : ''}Assessment ${r.assessment}, kept as it is.` : ''))}</td></tr>`).join('')}</tbody></table></div>${list.length > 200 ? `<p class="hd-muted">${number(list.length - 200)} more entries are not shown.</p>` : ''}`;
        }
        const filter = result => `<div class="mantis-tabs ti-switch" role="group" aria-label="Entries shown">${[['', `All ${number(result.rows.length)}`], ...Object.entries(RESULT).filter(([k]) => result.counts[k]).map(([k, [name]]) => [k, `${name} ${number(result.counts[k])}`])].map(([k, name]) => `<button type="button" class="${k === shown ? 'active' : ''}" aria-pressed="${k === shown}" data-shown="${k}">${esc(name)}</button>`).join('')}</div>`;
        const watchFilter = (result, draw) => body.querySelectorAll('[data-shown]').forEach(b => b.addEventListener('click', () => { shown = b.dataset.shown; draw(result); }));
        function review(result) {
            const usable = result.counts.new + result.counts.existing;
            body.innerHTML = `<div class="cm-form">${filter(result)}${result.ambiguous_count || as ? `<label class="cm-field cm-inline"><span>Treat entries with an unclear type as</span><select class="sigma-filter-select" data-as><option value="">Do not import</option><option value="domain" ${as === 'domain' ? 'selected' : ''}>Domain</option><option value="filename" ${as === 'filename' ? 'selected' : ''}>Filename</option></select></label>` : ''}${rows(result)}<p class="hd-alert error cm-error" role="alert" hidden></p></div>`;
            foot.innerHTML = `${button('Back', 'arrow_back', 'data-back')}${button(caseInfo ? `Link ${plural(usable, 'Indicator')}` : `Import ${plural(usable, 'Indicator')}`, '', `data-import ${usable ? '' : 'disabled'}`, 'primary')}`;
            watchFilter(result, review);
            body.querySelector('[data-as]')?.addEventListener('change', async event => { as = event.target.value; event.target.disabled = true; try { const next = await api('/iocs/import', 'POST', form(true)); shown = ''; review(next); } catch (error) { event.target.disabled = false; showError(modal, error.message); } });
            foot.querySelector('[data-back]').addEventListener('click', input);
            foot.querySelector('[data-import]').addEventListener('click', event => submit(modal, event.currentTarget, async () => { const done = await api('/iocs/import', 'POST', form(false)); onDone?.(done); if (modal.isConnected) { shown = ''; finished(done); } }));
        }
        function finished(result) {
            const lost = result.rows.filter(r => ['invalid', 'ambiguous'].includes(r.status));
            body.innerHTML = `<div class="cm-form"><p class="hd-alert ok">${icon('check_circle')} <span>${plural(result.created, 'new indicator')} saved, ${plural(result.counts.existing, 'existing indicator')} reused${caseInfo ? `, ${number(result.linked)} linked to this case` : ''}.${lost.length ? ` ${plural(lost.length, 'entry', 'entries')} not imported.` : ''}</span></p>${filter(result)}${rows(result)}</div>`;
            foot.innerHTML = `${lost.length ? button('Copy Entries Not Imported', 'content_copy', 'data-copy') : ''}${button('Done', '', 'data-modal-close', 'primary')}`;
            watchFilter(result, finished);
            foot.querySelector('[data-copy]')?.addEventListener('click', async () => toast(await window.MantisUtils.copyText(lost.map(r => r.value).join('\n')) ? 'Copied' : 'The text could not be copied', 'info'));
        }
        input();
    }

    window.CaseTools = { api, submit, showError, confirmType, button, options, state, toast, plural, number, TYPES, ASSESSMENTS, CONFIDENCE, STATUSES, caseSelect, searchSelect, tagInput, addToCase, iocItem, evidenceItem, editIndicator, linkIndicator, importIndicators };
})();

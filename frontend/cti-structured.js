// Structured Intelligence of one CTI article: extraction, evidence, analyst decisions and promotion (backend/cti_intel_extract.py).
(function () {
    const { escapeHtml: esc, icon, badge, formatDate, stateHtml, getJson } = window.MantisUtils;
    const send = (url, method, body) => getJson(url, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const plural = (n, word) => `${Number(n).toLocaleString()} ${n === 1 ? word : word.endsWith('y') ? `${word.slice(0, -1)}ies` : `${word}s`}`;
    const words = value => String(value || '').replaceAll('_', ' ');
    const title = value => words(value).replace(/^./, c => c.toUpperCase());

    const TYPES = { threat_actor: 'Threat actor', malware: 'Malware', tool: 'Tool', campaign: 'Campaign', organization: 'Organization', country: 'Country', industry: 'Industry', vulnerability: 'Vulnerability', attack_technique: 'ATT&CK technique', indicator: 'Indicator' };
    const CLAIMS = {
        explicit_claim: ['Stated by the article', 'The article states this as a fact.'], reported_attribution: ['Reported attribution', 'The article credits somebody for this assessment.'],
        inferred: ['Inferred', 'The article does not say this directly.'], uncertain: ['Uncertain', 'The wording is hedged, or the class is not known.'], contradicted: ['Contradicted', 'The article disputes this.'],
    };
    const STATUS = { pending_review: ['schedule', 'Pending', 'neutral'], approved: ['check_circle', 'Approved', 'valid'], rejected: ['block', 'Rejected', 'status'], revoked: ['undo', 'Revoked', 'medium'] };
    const RUN_STATUS = { pending_review: 'Waiting for review', partially_reviewed: 'Review in progress', approved: 'Reviewed, all approved', rejected: 'Reviewed, all rejected', revoked: 'Revoked', reviewed: 'Reviewed', empty: 'Nothing found' };
    const MODES = { full_text: 'AI, full text', metadata_only: 'AI, title only', deterministic_only: 'Local extraction' };
    const KB = { exact_match: 'Knowledge Base: exact name', alias_match: 'Knowledge Base: known alias', linked_manual: 'Knowledge Base: linked by analyst', ambiguous: 'Several Knowledge Base records match', candidate_new: 'Not in the Knowledge Base', unmatched: 'No Knowledge Base link' };
    const LINKABLE = ['threat_actor', 'malware', 'tool'], FROM_ARTICLE = ['vulnerability', 'attack_technique', 'indicator'];
    const ROLES = { country: ['targeted', 'origin', 'mentioned'], industry: ['targeted', 'mentioned'] };
    const FILTERS = [['all', 'All'], ['pending_review', 'Pending'], ['approved', 'Approved'], ['closed', 'Rejected or revoked']];

    const kindOf = row => row.relation_type ? 'relationship' : 'entity';
    const keyOf = row => `${kindOf(row)}:${row.id}`;
    const refOf = row => ({ kind: kindOf(row), id: row.id, version: row.row_version });
    const nameOf = row => row.relation_type ? `${row.subject_label} ${row.relation_label} ${row.object_label}` : row.label;
    const passage = ref => ref === 't' ? 'Title' : ref === 'ind' ? 'Extracted by MANTIS' : ref ? `Passage ${ref.slice(1)}` : 'No reference';
    const button = (label, glyph, attrs, primary = false, disabled = '') => `<button type="button" class="${primary ? 'sigma-btn-primary' : 'sigma-btn-secondary'} hd-small" ${attrs} ${disabled ? `disabled title="${esc(disabled)}"` : ''}>${glyph ? icon(glyph) : ''} ${label}</button>`;
    const options = (values, current, label = title) => values.map(v => `<option value="${esc(v)}" ${v === current ? 'selected' : ''}>${esc(label(v))}</option>`).join('');

    function mount(box, { id, modal }) {
        const state = { data: null, filter: 'all', selected: new Set(), open: new Set(), editing: '', busy: false, message: null, history: {}, loaded: false };
        let request = 0;
        box.dataset.aiSource = 'cti_articles';
        const ext = () => state.data?.extraction || null;
        const all = () => ext() ? [...ext().entities, ...ext().relationships] : [];
        const find = key => all().find(row => keyOf(row) === key);
        const notify = (text, tone) => window.showNotification?.(text, tone);

        // ---- Header: what is there, what may be sent, one next step ----
        function headerHtml() {
            const { eligibility: rights } = state.data, run = ext(), gone = sourceGone(), sendable = ['full_text', 'metadata_only'].includes(rights.level);
            const what = rights.level === 'full_text' ? 'The article text is sent to your AI provider.' : sendable ? 'Only the title, publisher and date are sent to your AI provider.' : rights.reason;
            const actions = gone ? '' : run
                ? `${sendable ? button('Re-extract', 'refresh', `data-cte-run="force" title="${esc(what)}"`) : ''}${run.extraction_mode === 'deterministic_only' && !sendable ? button('Extract again', 'refresh', 'data-cte-run="local-force"') : button('Local only', 'computer', 'data-cte-run="local" title="CVEs, techniques, indicators and known names. Nothing is sent to an AI provider."')}`
                : sendable ? `${button('Extract intelligence', 'auto_awesome', `data-cte-run="auto" title="${esc(what)}"`, true)}${button('Local only', 'computer', 'data-cte-run="local" title="CVEs, techniques, indicators and known names. Nothing is sent to an AI provider."')}`
                    : button('Extract locally', 'computer', 'data-cte-run="local"', true);
            const status = run ? RUN_STATUS[run.status] || title(run.status) : 'Not extracted';
            return `<header class="cte-head"><div><strong>${esc(status)}</strong><p class="hd-muted">${[
                run && `${MODES[run.extraction_mode] || run.extraction_mode}${run.model ? ` (${esc(run.model)})` : ''}, ${esc(formatDate(run.created_at))}`,
                state.data.view === 'admin' && run && `extracted by ${esc(run.created_by)}`,
                `<span title="${esc(rights.reason)}">${icon(rights.level === 'full_text' ? 'lock_open' : 'lock')} ${esc(rights.label)}</span>`,
            ].filter(Boolean).join('<span aria-hidden="true"> · </span>')}</p></div><div class="cte-actions">${actions}</div></header>`;
        }

        function noticesHtml() {
            const out = [], { data } = state, run = ext();
            if (state.message) out.push(`<div class="hd-alert ${state.message.tone}" role="${state.message.tone === 'error' ? 'alert' : 'status'}">${icon(state.message.tone === 'error' ? 'error' : 'info')}<span>${esc(state.message.text)}</span></div>`);
            if (data.last_failure && !state.message) out.push(`<div class="hd-alert error">${icon('error')}<span>The last extraction failed on ${esc(formatDate(data.last_failure.at))}: ${esc(data.last_failure.message)}${run ? ' The earlier result is still shown.' : ''}</span></div>`);
            if (run?.source_changed) out.push(`<div class="hd-alert warn">${icon('warning')}<span>The article changed after this extraction. Records whose evidence is gone are marked and no longer shown elsewhere.</span></div>`);
            if (run ? !['full_text', 'metadata_only'].includes(data.eligibility.level) : data.eligibility.level !== 'full_text') out.push(`<div class="hd-alert">${icon('lock')}<span>${esc(data.eligibility.reason)}</span></div>`);
            const notes = run?.notes || {}, dropped = Object.entries(notes.discarded || {}), count = dropped.reduce((n, [, v]) => n + v, 0);
            (notes.partial || []).forEach(text => out.push(`<div class="hd-alert warn">${icon('warning')}<span>Partial extraction. ${esc(text)}</span></div>`));
            if (notes.not_carried) out.push(`<div class="hd-alert">${icon('history')}<span>${plural(notes.not_carried, 'earlier decision')} did not carry over, because the claim or its evidence is not the same any more.</span></div>`);
            if (count) out.push(`<details class="cte-more"><summary>${plural(count, 'unsupported proposal')} discarded</summary><ul class="ca-points">${dropped.map(([reason, n]) => `<li>${esc(reason)}: ${n}</li>`).join('')}</ul></details>`);
            return out.join('');
        }

        // ---- One record ----
        const statusHtml = row => { const [glyph, label, tone] = STATUS[row.review_status]; return `<span class="sigma-badge ${tone} cte-status">${icon(glyph)} ${label}</span>`; };
        const endProblem = row => ['subject', 'object'].map(side => ['rejected', 'revoked'].includes(row[`${side}_status`]) && `“${row[`${side}_label`]}” is ${row[`${side}_status`]}. Approve it first.`).find(Boolean) || '';
        const sourceGone = () => state.data?.source_available === false ? 'The source article is no longer stored. Its records can only be revoked.' : '';
        const blocked = row => row.problem_text || sourceGone() || (row.relation_type ? endProblem(row) : '');

        function rowHtml(row) {
            const key = keyOf(row), open = state.open.has(key), relation = Boolean(row.relation_type);
            const [claim, meaning] = CLAIMS[row.claim_type] || [title(row.claim_type), ''];
            const main = relation ? `<strong>${esc(row.subject_label)}</strong> <span class="cte-verb">${esc(row.relation_label)}</span> <strong>${esc(row.object_label)}</strong>`
                : `<strong class="${row.entity_type === 'indicator' ? 'hd-mono' : ''}">${row.entity_type === 'country' ? window.MantisUtils.country(row.label) : esc(row.label)}</strong> <span class="hd-muted">${esc(TYPES[row.entity_type])}${row.role && row.entity_type !== 'indicator' ? `, ${esc(row.role)}` : ''}</span>`;
            const facts = [`<span title="${esc(meaning)}">${esc(claim)}</span>`, row.activity_date && `<span>Activity ${esc(row.activity_date)}</span>`,
                !relation && LINKABLE.includes(row.entity_type) && `<span class="${row.kb_match_status === 'ambiguous' ? 'cte-warn' : ''}">${esc(KB[row.kb_match_status] || '')}</span>`,
                Object.keys(row.corrected || {}).length && '<span>Corrected</span>', row.problem_text && `<span class="cte-warn">${icon('warning')} ${esc(row.problem === 'not_permitted' ? 'Not permitted' : 'Not valid any more')}</span>`].filter(Boolean).join('');
            const why = blocked(row), approved = row.review_status === 'approved', name = esc(nameOf(row));
            return `<li class="cte-row${open ? ' is-open' : ''}" data-cte-row="${key}">
                <input type="checkbox" data-cte-pick="${key}" aria-label="Select ${name}" ${state.selected.has(key) ? 'checked' : ''}>
                <button type="button" class="cte-main" data-cte-toggle="${key}" aria-expanded="${open}"><span class="cte-name">${main}</span><span class="cte-facts">${facts}</span>
                    ${!open ? `<span class="cte-quote">${row.evidence_withheld ? 'Evidence withheld by the current terms' : row.evidence_ref === 'ind' ? 'Extracted by MANTIS from the article' : row.evidence_excerpt ? `“${esc(row.evidence_excerpt)}”` : 'The quote is no longer stored'}</span>` : ''}</button>
                ${statusHtml(row)}
                <div class="cte-row-actions">${approved
                    ? `<button type="button" class="sigma-btn-secondary hd-small" data-cte-one="revoked" title="Revoke" aria-label="Revoke ${name}">${icon('undo')}</button>`
                    : `<button type="button" class="sigma-btn-secondary hd-small" data-cte-one="approved" title="${esc(why || 'Approve')}" aria-label="Approve ${name}" ${why ? 'disabled' : ''}>${icon('check')}</button>
                       <button type="button" class="sigma-btn-secondary hd-small" data-cte-one="rejected" title="Reject" aria-label="Reject ${name}" ${row.review_status === 'pending_review' ? '' : 'disabled'}>${icon('close')}</button>`}
                </div>${open ? detailHtml(row) : ''}</li>`;
        }

        function detailHtml(row) {
            const key = keyOf(row), linkable = LINKABLE.includes(row.entity_type), changes = Object.entries(row.corrected || {}).filter(([k]) => k !== 'kb_record_id');
            const label = { normalized_name: 'name', role: 'role', claim_type: 'classification', confidence: 'confidence', activity_date: 'activity date', aliases_json: 'aliases' };
            const facts = [['Evidence', row.evidence_withheld ? 'The quote is not shown, because the current terms of the source do not permit it.' : sourceGone() ? 'No longer stored, so it cannot be checked here.' : `<q>${esc(row.evidence_excerpt || 'None')}</q> <span class="hd-muted">${esc(passage(row.evidence_ref))}</span>`],
                ['Classification', `${esc((CLAIMS[row.claim_type] || [row.claim_type])[0])}. <span class="hd-muted">${esc((CLAIMS[row.claim_type] || ['', ''])[1])}</span>`],
                ['Confidence', `${esc(title(row.confidence))} <span class="hd-muted">(${row.extraction_method === 'ai' ? 'proposed by AI' : 'local extraction'})</span>`],
                row.relation_type && ['Activity date', esc(row.activity_date || 'Not stated in the evidence')],
                !row.relation_type && row.raw_name !== row.label && ['Named in the article', esc(row.raw_name)],
                row.aliases?.length && ['Aliases in the article', esc(row.aliases.join(', '))],
                linkable && ['Knowledge Base', row.kb_record_id ? `${esc(KB[row.kb_match_status])} <span class="hd-muted">(${esc(row.kb_source)})</span> <button type="button" class="tgm-more" data-cte-open-kb="${esc(row.kb_record_id)}">Open record</button>` : `${esc(KB[row.kb_match_status] || KB.unmatched)}${row.kb_match_status === 'ambiguous' ? '. <span class="hd-muted">Nothing is linked. Use Correct to choose one.</span>' : ''}`],
                changes.length && ['Before the correction', esc(changes.map(([k, v]) => `${label[k] || k}: ${k === 'claim_type' ? (CLAIMS[v] || [v])[0] : v || 'empty'}`).join('; '))],
                row.reviewed_at && ['Last decision', `${esc(row.reviewed_by || 'Unknown')}, ${esc(formatDate(row.reviewed_at))}`]].filter(Boolean);
            const history = state.history[key];
            return `<div class="cte-detail">${row.problem_text ? `<p class="hd-alert warn">${icon('warning')}<span>${esc(row.problem_text)}</span></p>` : ''}
                <dl class="hd-meta-list">${facts.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('')}</dl>
                ${state.editing === key ? formHtml(row) : `<div class="cte-actions">${button('Correct', 'edit', `data-cte-edit="${key}"`, false, row.problem_text || sourceGone())}${linkable && !sourceGone() ? overlayButton(row) : ''}${button(history ? 'Hide history' : 'History', 'history', `data-cte-history="${key}"`)}</div>`}
                ${history ? `<ol class="cte-history">${history.length ? history.map(e => `<li>${esc(title(e.action))} by ${esc(e.actor || 'unknown')}, ${esc(formatDate(e.created_at))}${Object.entries(e.changes).filter(([k]) => label[k]).map(([k, v]) => `. ${esc(label[k])}: ${esc(words(v[0]) || 'empty')} to ${esc(words(v[1]) || 'empty')}`).join('')}</li>`).join('') : '<li>No decision yet.</li>'}</ol>` : ''}</div>`;
        }

        // An alias needs a record that it belongs to, and a new record needs a name that the Knowledge Base does not know.
        function overlayButton(row) {
            const alias = Boolean(row.kb_record_id), known = alias && row.raw_name.toLowerCase() === row.label.toLowerCase();
            if (known || row.kb_match_status === 'alias_match' || row.kb_match_status === 'ambiguous') return '';
            const why = row.review_status !== 'approved' ? 'Approve this entity first. A Knowledge Base change needs approved evidence.' : row.problem_text;
            const verb = state.data.can_publish_overlay ? 'Add' : 'Propose';
            return button(alias ? `${verb} “${esc(row.raw_name)}” as alias` : `${verb} as new record`, 'add', `data-cte-overlay="${alias ? 'alias' : 'new_record'}"`, false, why);
        }

        function formHtml(row) {
            const field = (label, control, hint = '') => `<label class="cm-field"><span class="cm-label">${label}${hint ? ` <small>${hint}</small>` : ''}</span>${control}</label>`;
            const claim = field('Classification', `<select class="sigma-filter-select" name="claim_type">${options(Object.keys(CLAIMS), row.claim_type, v => CLAIMS[v][0])}</select>`);
            const confidence = field('Confidence', `<select class="sigma-filter-select" name="confidence">${options(['high', 'medium', 'low', 'uncertain'], row.confidence)}</select>`);
            const name = row.relation_type ? field('Activity date', `<input type="text" class="hd-input hd-mono" name="activity_date" maxlength="10" placeholder="YYYY-MM-DD" value="${esc(row.activity_date)}">`, 'Year or month is enough')
                : FROM_ARTICLE.includes(row.entity_type) ? '' : row.entity_type === 'industry' ? field('Industry', `<input type="text" class="hd-input" name="normalized_name" maxlength="200" value="${esc(row.label)}">`)
                    : field('Name', `<input type="text" class="hd-input" name="normalized_name" maxlength="200" value="${esc(row.label)}">`, row.entity_type === 'country' ? 'Country name or code' : '');
            const role = ROLES[row.entity_type] ? field('Role', `<select class="sigma-filter-select" name="role">${options(ROLES[row.entity_type], row.role)}</select>`) : '';
            return `<form class="cm-form cte-form" data-cte-form="${keyOf(row)}" novalidate><div class="cte-fields">${name}${role}${claim}${confidence}</div>
                ${LINKABLE.includes(row.entity_type) ? '<div class="cm-field"><span class="cm-label">Knowledge Base record <small>Clear it to remove the link</small></span><div data-cte-kb></div></div>' : ''}
                <p class="hd-alert error" role="alert" hidden></p>
                <div class="cte-actions"><button type="submit" class="sigma-btn-primary hd-small" value="approve">${icon('check')} Save and approve</button><button type="submit" class="sigma-btn-secondary hd-small" value="save">Save correction</button>${button('Cancel', '', 'data-cte-cancel')}</div></form>`;
        }

        function mountKbPicker(row) {
            const holder = box.querySelector('[data-cte-kb]');
            if (!holder) return;
            const current = row.kb_record_id ? { key: row.kb_record_id, name: row.label, source: row.kb_source } : null;
            state.picker = window.CaseTools.searchSelect(holder, {
                placeholder: `Search ${TYPES[row.entity_type].toLowerCase()} records`, label: 'Search Knowledge Base records', empty: 'No record matches. You can propose a new record after approval.', value: current, text: r => r.name,
                find: async q => { const found = (await getJson(`/api/cti/kb-candidates?entity_type=${row.entity_type}&q=${encodeURIComponent(q || row.raw_name)}`)).candidates; return { items: found, total: found.length }; },
                row: r => `<strong>${esc(r.name)}</strong><small>${esc([r.source, r.match, r.external_ids?.map(i => i.id).join(', '), r.aliases?.length ? `also ${r.aliases.slice(0, 3).join(', ')}` : ''].filter(Boolean).join(' · '))}</small>`,
                onChange: item => { const input = box.querySelector('[data-cte-form] [name="normalized_name"]'); if (item && input) input.value = item.name; },
            });
        }

        // ---- Lists ----
        const visible = row => state.filter === 'all' || (state.filter === 'closed' ? ['rejected', 'revoked'].includes(row.review_status) : row.review_status === state.filter);
        function toolbarHtml() {
            const chosen = all().filter(row => state.selected.has(keyOf(row))), shown = all().filter(visible), rows = all();
            const open = chosen.filter(r => r.review_status !== 'approved'), approved = chosen.filter(r => r.review_status === 'approved');
            const why = open.length ? '' : chosen.length ? 'The selection has no record to approve.' : 'Select records first.';
            const problem = open.map(row => blocked(row)).find(text => text && !/Approve it first/.test(text)) || '';
            return `<div class="cte-toolbar"><div class="mantis-tabs ti-switch" role="group" aria-label="Filter by review status">${FILTERS.map(([key, label]) => {
                const n = key === 'all' ? rows.length : key === 'closed' ? rows.filter(r => ['rejected', 'revoked'].includes(r.review_status)).length : rows.filter(r => r.review_status === key).length;
                return `<button type="button" class="${state.filter === key ? 'active' : ''}" aria-pressed="${state.filter === key}" data-cte-filter="${key}">${label} <small>${n}</small></button>`;
            }).join('')}</div>
            <div class="cte-select"><label><input type="checkbox" data-cte-all ${shown.length && shown.every(r => state.selected.has(keyOf(r))) ? 'checked' : ''} ${shown.length ? '' : 'disabled'}> ${chosen.length ? `${chosen.length} selected` : 'Select shown'}</label>
                <div class="cte-actions">${button('Approve', 'check', 'data-cte-bulk="approved"', !(why || problem), why || problem)}${button('Reject', 'close', 'data-cte-bulk="rejected"', false, chosen.some(r => r.review_status === 'pending_review') ? '' : 'Select pending records first.')}
                ${button('Revoke', 'undo', 'data-cte-bulk="revoked"', false, approved.length ? '' : 'Select approved records first.')}${button('Add to case', 'folder_open', 'data-cte-case="own"', false, sourceGone() || (approved.length ? '' : 'Select approved records first.'))}</div></div></div>`;
        }
        const listHtml = (label, rows) => { const shown = rows.filter(visible); return `<h4 class="mantis-section">${label} (${shown.length})</h4>${shown.length ? `<ul class="cte-list">${shown.map(rowHtml).join('')}</ul>` : `<p class="hd-muted">${rows.length ? 'None with this status.' : 'None found.'}</p>`}`; };

        function sharedHtml() {
            const rows = [...state.data.shared.relationships, ...state.data.shared.entities];
            if (!rows.length) return '';
            return `<details class="cte-more" ${ext() ? '' : 'open'}><summary>Approved by other analysts (${rows.length})</summary><ul class="cte-list">${rows.map(row => `<li class="cte-row cte-shared"><div class="cte-main"><span class="cte-name"><strong>${esc(nameOf(row))}</strong> ${row.relation_type ? '' : `<span class="hd-muted">${esc(TYPES[row.entity_type])}${row.role && row.entity_type !== 'indicator' ? `, ${esc(row.role)}` : ''}</span>`}</span>
                <span class="cte-facts"><span>${esc((CLAIMS[row.claim_type] || [row.claim_type])[0])}</span><span>${esc(row.reviewed_by)}, ${esc(formatDate(row.reviewed_at))}</span></span>${row.evidence_ref === 'ind' || !row.evidence_excerpt ? '' : `<span class="cte-quote">“${esc(row.evidence_excerpt)}”</span>`}</div>${statusHtml(row)}</li>`).join('')}</ul><div class="cte-actions">${button('Add to case', 'folder_open', 'data-cte-case="shared"', false, sourceGone())}</div></details>`;
        }
        function overlaysHtml() {
            const rows = state.data.overlays;
            if (!rows.length) return '';
            const label = { proposed: 'Proposed', approved: 'Approved', rejected: 'Rejected', revoked: 'Revoked' };
            return `<h4 class="mantis-section">Local Knowledge Base changes (${rows.length})</h4><ul class="cte-list">${rows.map(o => `<li class="cte-row cte-shared"><div class="cte-main"><span class="cte-name"><strong>${esc(o.alias_value || o.canonical_name)}</strong> <span class="hd-muted">${o.overlay_type === 'alias' ? `alias of ${esc(o.target_name)}` : 'new record'}</span></span>
                <span class="cte-facts"><span>by ${esc(o.created_by)}</span>${o.status === 'approved' && !o.effective ? `<span class="cte-warn">${icon('warning')} Not in use: its evidence is not approved any more</span>` : ''}</span></div><span class="sigma-badge ${o.status === 'approved' ? 'valid' : 'neutral'} cte-status">${label[o.status]}</span>
                <div class="cte-row-actions">${state.data.can_publish_overlay && o.status === 'proposed' ? `${button('Approve', '', `data-cte-publish="${o.id}:approved"`)}${button('Reject', '', `data-cte-publish="${o.id}:rejected"`)}` : state.data.can_publish_overlay && o.status === 'approved' ? button('Revoke', '', `data-cte-publish="${o.id}:revoked"`) : ''}${o.overlay_type === 'new_record' && o.effective ? button('Open', '', `data-cte-open-kb="overlay:${o.id}"`) : ''}</div></li>`).join('')}</ul>`;
        }
        const pastHtml = () => state.data.history.length ? `<details class="cte-more"><summary>Earlier extractions (${state.data.history.length})</summary><ul class="ca-points">${state.data.history.map(h => `<li>${esc(formatDate(h.created_at))}, ${esc(MODES[h.mode] || h.mode)}${h.model ? ` (${esc(h.model)})` : ''}: ${h.approved} approved, ${h.rejected} rejected, ${h.revoked} revoked, ${h.pending} open${h.current ? '. Still in use beside this one' : '. Replaced, not used any more'}</li>`).join('')}</ul></details>` : '';
        function datesHtml() {
            const run = ext(), period = [run.activity_start, run.activity_end].filter(Boolean);
            const parts = [period.length && `Activity period: ${period.join(' to ')}`, run.incident_dates.length && `Incident dates: ${run.incident_dates.map(d => d.date).join(', ')}`].filter(Boolean);
            return parts.length ? `<p class="hd-muted">${esc(parts.join('. '))}. Stated in the article, not reviewed.</p>` : '';
        }

        function render() {
            const active = document.activeElement, focus = box.contains(active) ? [...active.attributes].filter(a => a.name.startsWith('data-cte')).map(a => `[${a.name}="${CSS.escape(a.value)}"]`).join('') : '';
            const row = active?.closest?.('[data-cte-row]')?.dataset.cteRow;
            const run = ext();
            const empty = !run ? stateHtml('empty', 'No structured intelligence of yours for this article', 'An extraction proposes entities and relationships with the words that support them. Other modules only see what you approve.')
                : !all().length ? stateHtml('empty', 'The extraction found no supported intelligence', 'Nothing in this article could be proposed with evidence.') : '';
            box.innerHTML = `${headerHtml()}${noticesHtml()}${empty || `${datesHtml()}${toolbarHtml()}${listHtml('Relationships', run.relationships)}${listHtml('Entities', run.entities)}`}${overlaysHtml()}${sharedHtml()}${pastHtml()}`;
            const pick = box.querySelector('[data-cte-all]');
            if (pick && !pick.checked) pick.indeterminate = all().filter(visible).some(r => state.selected.has(keyOf(r)));
            if (state.editing && find(state.editing)) mountKbPicker(find(state.editing));
            if (focus) (box.querySelector(`${row ? `[data-cte-row="${CSS.escape(row)}"] ` : ''}${focus}:not(:disabled)`) || (row && box.querySelector(`[data-cte-toggle="${CSS.escape(row)}"]`)))?.focus({ preventScroll: true });
        }

        function accept(data) {
            state.data = data;
            const keys = new Set(all().map(keyOf));
            for (const set of [state.selected, state.open]) [...set].forEach(key => keys.has(key) || set.delete(key));
            if (!keys.has(state.editing)) state.editing = '';
            state.history = {};
            render();
        }

        // ---- Actions. Every one ends with a message, and a conflict reloads what changed. ----
        async function act(work, done, onError) {
            if (state.busy) return;
            state.busy = true;
            box.setAttribute('aria-busy', 'true');
            try {
                const data = await work();
                if (!box.isConnected) return;
                state.message = null;
                if (data?.eligibility) accept(data);
                if (done) notify(typeof done === 'function' ? done(data) : done, 'success');
            } catch (error) {
                if (!box.isConnected) return;
                if (onError && error.status !== 409) { onError(error.message); return; }
                state.message = { tone: 'error', text: error.message };
                if (error.status === 409) {
                    state.editing = ''; state.selected.clear();
                    try { state.data = await getJson(`/api/cti/article/${id}/extraction`); state.message.text += ' The current version is shown now.'; } catch { /* the first error is the useful one */ }
                }
                render();
                notify(error.message, 'error');
            } finally {
                state.busy = false;
                box.removeAttribute('aria-busy');
            }
        }
        const bulk = (rows, decision, done) => act(() => send(`/api/cti/extraction/${ext().id}/bulk-review`, 'POST', { decision, items: rows.map(refOf) }), () => { rows.forEach(r => state.selected.delete(keyOf(r))); render(); return done || `${plural(rows.length, 'record')} ${decision}.`; });
        const missingEnds = rows => { const ids = new Set(rows.filter(r => !r.relation_type).map(r => r.id)); const wanted = new Set(rows.filter(r => r.relation_type).flatMap(r => [r.subject_entity_id, r.object_entity_id])); return ext().entities.filter(e => wanted.has(e.id) && !ids.has(e.id) && e.review_status !== 'approved'); };
        async function approve(rows) {
            const ends = missingEnds(rows);
            if (ends.length && !await window.mantisConfirm({ title: 'Approve the entities too?', message: `A relationship needs both of its entities. This also approves: ${ends.map(nameOf).join(', ')}.`, confirmText: 'Approve all' })) return;
            bulk([...rows, ...ends], 'approved');
        }
        async function revoke(rows) {
            if (await window.mantisConfirm({ title: `Revoke ${plural(rows.length, 'approval')}?`, message: 'The records disappear from Knowledge Bases, Country Threat Landscape and Vulnerability Intelligence. Relationships of a revoked entity go back to review. Evidence that was already added to a case stays there.', confirmText: 'Revoke' })) bulk(rows, 'revoked');
        }
        async function run(kind) {
            const force = kind.endsWith('force');
            const approved = all().filter(r => r.review_status === 'approved').length;
            if (kind === 'force' && approved && !await window.mantisConfirm({ title: 'Extract this article again?', message: `This sends a new request to your AI provider. ${plural(approved, 'approval')} carry over only where the claim and its evidence are identical. The others return to review.`, confirmText: 'Re-extract' })) return;
            const local = kind.startsWith('local');
            state.message = null;
            box.innerHTML = stateHtml('loading', local ? 'Extracting locally' : 'Reading the article with AI', local ? '' : 'This can take a minute. You can close the article: the result is saved.');
            const token = ++request;
            try {
                const data = await send(`/api/cti/article/${id}/extraction`, 'POST', { mode: local ? 'deterministic_only' : 'auto', force });
                if (!box.isConnected || token !== request) return;
                state.selected.clear(); state.editing = ''; state.filter = 'all';
                state.message = data.failure ? { tone: 'error', text: `${data.failure.message}${data.extraction ? ' The earlier result is still shown.' : ''}` } : data.notice ? { tone: '', text: data.notice } : null;
                accept(data);
                notify(data.failure ? data.failure.message : data.cached ? 'Nothing changed, so the stored result is shown.' : `${plural(all().length, 'record')} ready for review.`, data.failure ? 'error' : 'success');
            } catch (error) {
                if (!box.isConnected) return;
                state.message = { tone: 'error', text: error.message };
                if (state.data) render(); else box.innerHTML = stateHtml('error', 'The extraction could not start', error.message);
                notify(error.message, 'error');
            }
            box.querySelector('[data-cte-run]')?.focus({ preventScroll: true });
        }
        function promote(rows) {
            window.CaseTools.addToCase({
                title: 'Add approved intelligence to a case', open: 'evidence', onOpen: () => {},
                notice: 'Each record keeps its class, evidence reference and extraction version. Indicators are not added to the IOC Registry.',
                items: rows.slice(0, 50).map(row => ({ part: 'items', label: nameOf(row), detail: [row.relation_type ? 'Relationship' : TYPES[row.entity_type], (CLAIMS[row.claim_type] || [row.claim_type])[0]].join(', '), data: refOf(row) })),
                send: body => send(`/api/cti/article/${id}/promote`, 'POST', body),
            });
        }

        async function toggleHistory(key) {
            if (state.history[key]) delete state.history[key];
            else {
                const row = find(key);
                try { state.history[key] = (await getJson(`/api/cti/extraction/${ext().id}/${kindOf(row)}/${row.id}/history`)).events; } catch (error) { notify(error.message, 'error'); return; }
            }
            if (box.isConnected) render();
        }

        box.addEventListener('change', event => {
            const pick = event.target.closest('[data-cte-pick]'), every = event.target.closest('[data-cte-all]');
            if (pick) {
                const set = (key, on) => on ? state.selected.add(key) : state.selected.delete(key), row = find(pick.dataset.ctePick);
                set(pick.dataset.ctePick, pick.checked);
                if (pick.checked && row.relation_type) missingEnds([row]).filter(e => e.review_status === 'pending_review').forEach(e => set(keyOf(e), true));
                render();
            } else if (every) { all().filter(visible).forEach(r => every.checked ? state.selected.add(keyOf(r)) : state.selected.delete(keyOf(r))); render(); }
        });
        box.addEventListener('submit', event => {
            event.preventDefault();
            const form = event.target, row = find(form.dataset.cteForm), data = new FormData(form), body = { expected_version: row.row_version };
            for (const [name, value] of data) if (value !== (name === 'normalized_name' ? row.label : row[name])) body[name] = String(value).trim();
            if (state.picker && LINKABLE.includes(row.entity_type) && (state.picker.value?.key || '') !== row.kb_record_id) body.kb_record_id = state.picker.value?.key || '';
            const approving = event.submitter?.value === 'approve', alert = form.querySelector('[role=alert]');
            const why = approving && row.relation_type && missingEnds([row]).length ? 'Approve both entities of this relationship first.' : '';
            const fail = text => { alert.textContent = text; alert.hidden = false; alert.scrollIntoView({ block: 'nearest' }); };
            if (why) return fail(why);
            if (approving) body.review_status = 'approved';
            else if (Object.keys(body).length === 1) return fail('Nothing was changed.');
            act(() => send(`/api/cti/extraction/${ext().id}/${kindOf(row)}/${row.id}`, 'PATCH', body), () => { state.editing = ''; render(); return approving ? 'Saved and approved.' : 'Correction saved. The record waits for review.'; }, fail);
        });
        box.addEventListener('click', event => {
            const el = event.target.closest('button');
            if (!el || state.busy) return;
            const d = el.dataset, row = find(el.closest('[data-cte-row]')?.dataset.cteRow || ''), chosen = all().filter(r => state.selected.has(keyOf(r)));
            if (d.cteRun) run(d.cteRun);
            else if (d.cteFilter) { state.filter = d.cteFilter; render(); }
            else if (d.cteToggle) { state.open.has(d.cteToggle) ? state.open.delete(d.cteToggle) : state.open.add(d.cteToggle); if (state.editing === d.cteToggle) state.editing = ''; render(); }
            else if (d.cteOne === 'approved') approve([row]);
            else if (d.cteOne === 'revoked') revoke([row]);
            else if (d.cteOne) bulk([row], d.cteOne);
            else if (d.cteBulk === 'approved') approve(chosen.filter(r => r.review_status !== 'approved'));
            else if (d.cteBulk === 'revoked') revoke(chosen.filter(r => r.review_status === 'approved'));
            else if (d.cteBulk) bulk(chosen.filter(r => r.review_status === 'pending_review'), 'rejected');
            else if (d.cteCase) promote(d.cteCase === 'own' ? chosen.filter(r => r.review_status === 'approved') : [...state.data.shared.relationships, ...state.data.shared.entities]);
            else if (d.cteEdit) { state.editing = d.cteEdit; render(); box.querySelector('[data-cte-form] :is(input, select)')?.focus({ preventScroll: true }); }
            else if ('cteCancel' in d) { const key = state.editing; state.editing = ''; render(); box.querySelector(`[data-cte-edit="${CSS.escape(key)}"]`)?.focus({ preventScroll: true }); }
            else if (d.cteHistory) toggleHistory(d.cteHistory);
            else if (d.cteOpenKb) { modal.mantisClose(true); window.KnowledgeBase?.openEntity?.(d.cteOpenKb); }
            else if (d.cteOverlay) act(async () => { await send('/api/cti/kb-overlays', 'POST', { overlay_type: d.cteOverlay, source_entity_id: row.id, target_kb_id: row.kb_record_id, publish: state.data.can_publish_overlay }); return getJson(`/api/cti/article/${id}/extraction`); }, state.data.can_publish_overlay ? 'Saved in the local Knowledge Base.' : 'Proposed. An administrator reviews it.');
            else if (d.ctePublish) { const [overlay, status] = d.ctePublish.split(':'); act(async () => { await send(`/api/cti/kb-overlays/${overlay}`, 'PATCH', { status }); return getJson(`/api/cti/article/${id}/extraction`); }, `Knowledge Base change ${status}.`); }
        });

        return {
            async open() {
                if (state.loaded) return;
                state.loaded = true;
                box.innerHTML = stateHtml('loading', 'Loading structured intelligence');
                try { accept(await getJson(`/api/cti/article/${id}/extraction`)); } catch (error) { state.loaded = false; if (box.isConnected) box.innerHTML = stateHtml('error', 'Structured intelligence could not be loaded', `${error.message} Open the tab again to retry.`); }
            },
        };
    }
    window.CtiStructured = { mount };
})();

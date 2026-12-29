/**
 * Agentic Malware Analysis (Malware Analysis, job details) and Agentic Threat Attribution (Case Manager).
 * One component for both: the analyst selects evidence, approves where it goes, follows the run, reviews the checked result and adds findings to a case.
 * Text from evidence and from the model is always escaped, never rendered as HTML or Markdown.
 */
(() => {
    const { escapeHtml: esc, icon, badge, formatDate, copyText, openModal, stateHtml, showProgress, menuHtml } = window.MantisUtils;
    const API = '/api/agentic/hermes';
    const ACTIVE = ['queued', 'running', 'cancelling'];
    const STAGES = { queued: 'Waiting for its turn', starting: 'Starting Hermes', started: 'Waiting for the model', answering: 'Receiving the answer', checking: 'Checking the answer against the evidence', finished: 'Finished' };
    const STATUS = { completed: ['valid', 'Completed'], failed: ['critical', 'Failed'], cancelled: ['neutral', 'Cancelled'], interrupted: ['medium', 'Interrupted'], unavailable: ['medium', 'Connection lost'], queued: ['neutral', 'Waiting'], running: ['neutral', 'Running'], cancelling: ['neutral', 'Cancelling'] };
    const BASIS = { observed: ['valid', 'Observed', 'The model says that the cited evidence states this directly.'], derived: ['neutral', 'Derived', 'A conclusion that follows from the cited evidence.'], inferred: ['neutral', 'Inferred', 'The most likely reading. Another one is possible.'], unsupported: ['medium', 'No evidence', 'The answer cited no valid evidence for this.'] };
    const STANDING = { supported: ['valid', 'Supported'], tentative: ['medium', 'Tentative'], reported: ['medium', 'Reported, not established'], insufficient: ['medium', 'Not enough evidence'], unsupported: ['medium', 'No evidence'] };
    const OUTCOME = { supported: 'valid', tentative: 'medium', unresolved: 'neutral', insufficient: 'medium' };
    const LEVEL = { low: 'Low', moderate: 'Moderate', high: 'High' };
    const KINDS = [['claim', 'Claims'], ['capability', 'Capabilities'], ['behavior', 'Behavior'], ['indicator', 'Indicators'], ['family', 'Malware families'], ['technique', 'ATT&CK techniques']];
    const TEXTS = { unknowns: 'Unknown', gaps: 'Intelligence gaps', limitations: 'Limitations', defensive_steps: 'Recommended defensive steps', next_steps: 'Recommended next steps' };
    const TASKS = {
        malware_analysis: { title: 'Agentic Malware Analysis', intro: 'Experimental. Hermes interprets the static evidence of this sample. You choose what it gets. The sample itself is never sent or executed.', none: 'No agentic analysis of this sample yet', back: 'capabilities, indicators and techniques' },
        threat_attribution: { title: 'Agentic Threat Attribution', intro: 'Experimental. A model behind Hermes weighs the evidence of this case for and against possible families, clusters and actors. "Not enough evidence" is a valid result. Attribution in MANTIS AI is a different function: it scores stored intelligence by fixed rules.', none: 'No attribution analysis of this case yet', back: 'claims, alternatives and gaps' }
    };
    const IOC_TYPES = ['ip', 'domain', 'url', 'hash'];
    const views = new Map();
    const number = value => Number(value || 0).toLocaleString();
    const plural = (n, word) => `${number(n)} ${word}${Number(n) === 1 ? '' : 's'}`;
    const toast = (text, tone) => window.showNotification?.(text, tone);
    const button = (label, glyph, act, data = '', primary = false, off = false) => `<button type="button" class="${primary ? 'sigma-btn-primary' : 'sigma-btn-secondary'}" data-aa="${act}" ${data}${off ? ' disabled' : ''}>${glyph ? icon(glyph) : ''} ${esc(label)}</button>`;
    const notice = (tone, html) => `<div class="hd-alert ${tone}">${icon(tone === 'error' ? 'error' : tone === 'warn' ? 'warning' : 'info')}<div>${html}</div></div>`;

    async function request(path, method = 'GET', body = null) {
        const response = await fetch(`${typeof API_BASE === 'string' ? API_BASE : ''}${API}${path}`, { method, ...(body ? { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : {}) });
        const data = await response.json().catch(() => ({}));
        if (response.ok) return data;
        const error = new Error(typeof data.detail === 'string' ? data.detail : response.status === 422 ? 'The selection is too large or not valid.' : `Request failed (${response.status})`);
        error.repeated = data.repeated;
        error.status = response.status;
        throw error;
    }

    class View {
        constructor(options) {
            Object.assign(this, options);
            this.mode = 'home';
            this.loadId = 0;
            this.text = TASKS[this.task];
            this.reset();
        }

        reset() { this.state = null; this.runs = null; this.failed = ''; this.shown = ''; this.result = null; this.resultError = ''; this.found = null; this.picked = new Set(); this.note = ''; this.approved = false; this.skills = new Set(); this.caseId = null; this.caseName = ''; this.chosen = new Set(); this.filter = ''; this.open = null; this.problem = ''; this.busy = ''; }

        attach(box) {
            if (this.box === box && box.dataset.aaReady) return;
            this.box = box;
            box.dataset.aaReady = '1';
            box.classList.add('aa');
            box.addEventListener('click', event => {
                const el = event.target.closest('[data-aa]');
                if (el && !el.disabled) this[`on_${el.dataset.aa}`]?.(el);
            });
            box.addEventListener('change', event => this.changed(event.target));
            box.addEventListener('input', event => {
                if (event.target.matches('[data-aa-filter]')) { this.filter = event.target.value; this.applyFilter(); }
                if (event.target.matches('[data-aa-note]')) { this.note = event.target.value; this.totals(); }
            });
            box.addEventListener('toggle', event => { if (event.target.matches?.('[data-aa-group]')) this.open.set(event.target.dataset.aaGroup, event.target.open); }, true);
            this.render();
            // Loads again whenever the page comes back into view, because the connection can change in Settings.
            this.watcher?.disconnect();
            let seen = false;
            this.watcher = new IntersectionObserver(entries => { const now = entries.at(-1).isIntersecting; if (now && !seen) this.load(); seen = now; });
            this.watcher.observe(box);
            this.load();
        }

        get visible() { return this.box?.isConnected && this.box.getClientRects().length > 0; }
        get active() { return this.runs?.find(run => ACTIVE.includes(run.status)); }
        get query() { return new URLSearchParams(Object.entries({ task: this.task, ...this.target })).toString(); }

        async load() {
            clearTimeout(this.timer);
            const mine = ++this.loadId;
            try {
                const [state, list] = await Promise.all([request('/status'), request(`/runs?${this.query}`)]);
                if (mine !== this.loadId) return;
                const mark = () => JSON.stringify([this.state, this.runs?.map(r => [r.run_id, r.status, r.cleanup, r.promoted?.length]), this.failed]), before = mark();
                const had = this.active;
                const target = this.state?.destination;
                this.state = state; this.runs = list.runs; this.failed = '';
                // An approval counts only for the destination that was shown.
                if (this.mode === 'select' && target !== state.destination && !this.busy) {
                    this.approved = false;
                    if (state.can_run && state.can_analyze) this.loadEvidence(); else this.mode = 'home';
                }
                const latest = this.runs.find(run => run.status === 'completed');
                if (had && this.runs[0]?.status === 'completed') this.shown = '';
                if (!this.runs.some(run => run.run_id === this.shown)) this.shown = latest?.run_id || '';
                if (this.shown && this.result?.run_id !== this.shown) await this.loadResult();
                if (mine !== this.loadId) return;
                if (this.mode === 'home') { if (mark() === before) this.progress(); else this.render(); }
            } catch (error) {
                if (mine !== this.loadId) return;
                this.failed = error.message;
                if (this.mode === 'home') this.render();
            }
            if ((this.active || this.runs?.[0]?.cleanup === 'pending') && this.box.isConnected) this.timer = setTimeout(() => this.load(), this.failed || !this.visible ? 5000 : 1500);
        }

        async loadResult() {
            const id = this.shown;
            this.result = null; this.resultError = ''; this.chosen.clear();
            try { const result = await request(`/runs/${id}/result`); if (id === this.shown) this.result = result; }
            catch (error) { if (id === this.shown) this.resultError = error.message; }
        }

        // ---- Start page: state, progress, latest result, history ----
        render() {
            if (!this.box) return;
            if (this.mode === 'select') return this.renderSelect();
            const s = this.state, run = this.active;
            if (!s) { this.box.innerHTML = this.failed ? stateHtml('error', 'The agentic analyses could not be loaded', this.failed, button('Try Again', 'refresh', 'reload')) : stateHtml('loading', 'Loading agentic analyses'); return; }
            const ready = s.can_run && s.can_analyze, first = !this.runs.length;
            const start = ready && !run ? button(first ? 'Select Evidence' : 'New Analysis', 'checklist', 'select', '', true) : '';
            let info = '';
            if (!s.can_run) info = this.disconnected();
            else if (!s.can_analyze) info = notice('', 'On this server only administrators start agentic analyses. An administrator can allow it for analysts in Settings, Agentic AI.');
            this.box.innerHTML = `<div class="hd-action-row aa-head"><div><h2>${esc(this.text.title)}</h2><p class="hd-muted">${esc(this.text.intro)}</p></div>${start && !first ? `<div class="hd-pane-actions">${start}</div>` : ''}</div>
                ${this.failed ? notice('error', esc(this.failed)) : ''}${this.problem ? notice('error', esc(this.problem)) : ''}
                ${first && ready ? stateHtml('empty', this.text.none, `Select evidence to get ${this.text.back}.`, start) : info}
                ${run ? `<section class="sigma-panel aa-run"><div data-aa-progress></div><div class="aa-row"><span class="hd-muted">${this.evidenceText(run)}</span>${button(run.status === 'cancelling' ? 'Cancelling' : 'Cancel', 'cancel', 'cancel', `data-id="${esc(run.run_id)}"`, false, run.status === 'cancelling')}</div></section>` : ''}
                ${!run && this.runs[0] && !['completed'].includes(this.runs[0].status) ? this.lastProblem(this.runs[0]) : ''}${this.cleanupHtml()}
                ${this.shown ? this.resultHtml() : ''}${this.historyHtml()}`;
            this.progress();
            this.selection();
        }

        disconnected() {
            const s = this.state, off = s.state === 'disabled';
            const title = off ? 'Hermes is turned off' : s.state === 'not_installed' ? 'Hermes is not connected' : s.state === 'unavailable' ? 'Hermes does not answer' : 'Hermes is not ready yet';
            const settings = s.can_manage ? button('Open Agentic AI Settings', 'settings', 'settings', '', !this.runs.length) : '';
            if (this.runs.length) return `${notice(s.state === 'unavailable' ? 'error' : 'warn', `<strong>${esc(title)}.</strong> ${esc(s.text)} Earlier results stay available.`)}${settings ? `<div class="hd-pane-actions">${settings}</div>` : ''}`;
            return stateHtml(s.state === 'unavailable' ? 'error' : 'empty', title, `${s.text} ${s.can_manage ? '' : 'An administrator can change this. '}All other functions of MANTIS work without Hermes.`, settings);
        }

        cleanupHtml() {
            const run = this.runs[0];
            if (!run || ACTIVE.includes(run.status) || !['failed', 'unknown'].includes(run.cleanup)) return '';
            return notice('warn', `<strong>The conversation may still be stored in Hermes.</strong> Hermes did not confirm that it was deleted after the last run. ${run.connection === 'server' ? 'Delete it on the Hermes server.' : 'MANTIS tries again after the next run.'}`);
        }

        lastProblem(run) {
            const [, label] = STATUS[run.status] || ['', run.status];
            if (run.status === 'cancelled') return notice('', `The analysis of ${esc(formatDate(run.created_at))} was cancelled. No result was saved.`);
            return notice(run.status === 'failed' ? 'error' : 'warn', `<strong>${esc(label)}.</strong> ${esc(run.error?.message || 'No reason was recorded.')} No result was saved.`);
        }

        progress() {
            const box = this.box?.querySelector('[data-aa-progress]'), run = this.active;
            if (!box || !run) return;
            const seconds = run.started_at ? Math.max(0, Math.round((Date.now() - Date.parse(run.started_at)) / 1000)) : 0;
            showProgress(box, { label: run.status === 'cancelling' ? 'Stopping Hermes' : STAGES[run.stage] || 'Working', detail: `Stops by itself after ${Math.round(run.timeout_s / 60)} minutes. You can leave this page.`, meta: run.started_at ? `${seconds} s` : '' });
        }

        evidenceText(run) { return run.evidence ? `${plural(run.evidence.items, 'item')}: ${Object.entries(run.evidence.groups).map(([name, n]) => `${esc(name)} ${n}`).join(', ')}` : ''; }

        historyHtml() {
            const rows = this.runs.filter(run => !ACTIVE.includes(run.status));
            if (!rows.length || rows.length === 1 && rows[0].run_id === this.shown) return '';
            return `<section class="aa-part"><h3>All analyses</h3><div class="hd-table-wrap"><table class="hd-table aa-history"><thead><tr><th>Started</th><th>Status</th><th>Evidence</th><th>Model</th><th>Added to case</th><th></th></tr></thead><tbody>${rows.map(run => {
                const done = run.status === 'completed', [tone, label] = STATUS[run.status] || ['neutral', run.status];
                const name = done ? `<button type="button" class="ti-linkbtn" data-aa="show" data-id="${esc(run.run_id)}">${esc(formatDate(run.created_at))}</button>` : esc(formatDate(run.created_at));
                return `<tr${run.run_id === this.shown ? ' class="aa-current"' : ''}><td>${name}${run.owner ? `<small class="hd-muted">${esc(run.owner)}</small>` : ''}</td><td>${badge(tone, label, run.error?.message || '')}</td><td>${plural(run.evidence?.items, 'item')}</td><td>${esc(run.model || 'Not reported')}</td><td>${run.promoted?.length ? plural(new Set(run.promoted.map(p => p.finding)).size, 'finding') : '<span class="hd-muted">None</span>'}</td>
                    <td><div class="sgm-row-actions">${menuHtml(`${done ? `<button type="button" data-aa="show" data-id="${esc(run.run_id)}">${icon('visibility')} View Result</button>` : ''}<button type="button" class="danger" data-aa="remove" data-id="${esc(run.run_id)}">${icon('delete')} Delete Analysis</button>`)}</div></td></tr>`;
            }).join('')}</tbody></table></div></section>`;
        }

        // ---- Result ----
        chips(ids) {
            const items = Object.fromEntries(this.result.evidence.map(item => [item.id, item]));
            return ids?.length ? `<span class="aa-chips">${ids.map(id => `<button type="button" class="mantis-chip hd-mono" data-aa="cite" data-id="${esc(id)}" title="${esc(items[id]?.title || '')}">${esc(id)}</button>`).join('')}</span>` : '<span class="hd-muted">None</span>';
        }

        resultHtml() {
            const run = this.runs.find(r => r.run_id === this.shown), r = this.result;
            if (this.resultError) return notice('error', esc(this.resultError));
            if (!r) return stateHtml('loading', 'Loading the result');
            const added = {};
            for (const p of run.promoted || []) (added[p.finding] ||= new Map()).set(p.case, p.case_id);
            const a = r.assessment, can = r.findings.filter(f => f.can_add);
            const words = f => `<div class="aa-finding"><strong>${esc(f.title)}</strong>${f.scope_label ? `<span class="hd-muted">${esc(f.scope_label)}</span>` : ''}${f.statement ? `<p>${esc(f.statement)}</p>` : ''}${f.explanation ? `<p class="hd-muted">${esc(f.explanation)}</p>` : ''}${f.notes.map(n => `<p class="aa-note">${icon('info')} ${esc(n)}</p>`).join('')}
                ${added[f.id] ? `<p class="aa-note">${icon('check_circle')} Added to ${[...added[f.id]].map(([name, id]) => `<button type="button" class="ti-linkbtn" data-aa="case" data-id="${id}">${esc(name)}</button>`).join(', ')}</p>` : ''}</div>`;
            const table = (kind, title) => {
                const rows = r.findings.filter(f => f.kind === kind), isClaim = kind === 'claim';
                if (!rows.length) return ['claim', 'capability'].includes(kind) && (isClaim || this.task === 'malware_analysis') && kind === (this.task === 'malware_analysis' ? 'capability' : 'claim') ? `<section class="aa-part"><h3>${title}</h3><p class="hd-muted">${isClaim ? 'The evidence supports no claim.' : 'None supported by the evidence.'}</p></section>` : '';
                return `<section class="aa-part"><h3>${title}</h3><div class="hd-table-wrap"><table class="hd-table aa-findings ${isClaim ? 'is-claims' : ''}"><thead><tr><th aria-label="Select"></th><th>Finding</th><th>${isClaim ? 'Standing' : 'Basis'}</th><th>${isClaim ? 'Supported by' : 'Evidence'}</th>${isClaim ? '<th>Contradicted by</th>' : ''}<th>Confidence</th></tr></thead><tbody>${rows.map(f => {
                    const [tone, label, tip] = (isClaim ? STANDING[f.standing] : kind === 'indicator' && f.basis === 'observed' ? ['neutral', 'In evidence', 'The value appears in the cited evidence. This does not show that it was used or is malicious.'] : BASIS[f.basis]) || ['neutral', f.basis, ''];
                    return `<tr><td><input type="checkbox" data-aa-find="${esc(f.id)}" ${this.chosen.has(f.id) ? 'checked' : ''} ${f.can_add ? '' : 'disabled title="A finding without valid evidence cannot be added to a case"'} aria-label="Select ${esc(f.title)}"></td><td>${words(f)}</td><td data-label="${isClaim ? 'Standing' : 'Basis'}">${badge(tone, label, tip || '')}</td><td data-label="${isClaim ? 'Supported by' : 'Evidence'}">${this.chips(f.evidence)}${isClaim && f.origins !== undefined && f.evidence.length ? `<small class="hd-muted aa-origins" title="Different original sources, not publications">${f.origins ? plural(f.origins, 'independent source') : 'No independent source'}</small>` : ''}</td>${isClaim ? `<td data-label="Contradicted by">${this.chips(f.against)}</td>` : ''}<td data-label="Confidence">${esc(LEVEL[f.confidence] || 'Not rated')}</td></tr>`;
                }).join('')}</tbody></table></div></section>`;
            };
            const list = name => r[name]?.length ? `<section class="aa-part"><h3>${TEXTS[name]}</h3><ul>${r[name].map(text => `<li>${esc(text)}</li>`).join('')}</ul></section>` : '';
            const names = Object.keys(TEXTS).filter(name => r[name]);
            return `<section class="aa-result" aria-label="Result">
                ${notice('', `<strong>AI-generated interpretation of ${esc(formatDate(run.finished_at))}.</strong> No analyst has verified it, and it is not part of a case until you add findings. ${this.task === 'malware_analysis' ? 'It rests on static evidence. Nothing was executed.' : ''}`)}
                ${a ? `<section class="sigma-panel aa-assessment"><div class="aa-row"><h3>Assessment</h3><span>${badge(OUTCOME[a.outcome], a.label)} <span class="hd-muted">Confidence: ${esc(LEVEL[a.confidence])}</span></span></div>${a.explanation ? `<p>${esc(a.explanation)}</p>` : ''}${a.notes.map(n => `<p class="aa-note">${icon('info')} ${esc(n)}</p>`).join('')}</section>` : ''}
                <section class="aa-part"><h3>Summary</h3><p class="cm-text">${esc(r.summary) || '<span class="hd-muted">The model wrote none.</span>'}</p></section>
                ${r.warnings.length ? notice('warn', `<strong>Checks of MANTIS</strong><ul>${r.warnings.map(w => `<li>${esc(w)}</li>`).join('')}</ul>`) : ''}
                ${can.length ? `<div class="aa-bar"><label class="aa-check"><input type="checkbox" data-aa-all> <span data-aa-count></span></label><div class="hd-pane-actions"><span class="hd-muted" data-aa-hint></span>${button('Download JSON', 'download', 'download')}${button('Add to Case', 'add', 'promote', '', true)}</div></div>` : `<div class="aa-bar"><span class="hd-muted">No finding can be added to a case.</span>${button('Download JSON', 'download', 'download')}</div>`}
                ${KINDS.map(([kind, title]) => table(kind, title)).join('')}
                ${r.alternatives ? `<section class="aa-part"><h3>Alternative hypotheses</h3>${r.alternatives.length ? `<div class="hd-table-wrap"><table class="hd-table aa-findings"><thead><tr><th>Hypothesis</th><th>Supported by</th><th>Contradicted by</th></tr></thead><tbody>${r.alternatives.map(x => `<tr><td><div class="aa-finding"><strong>${esc(x.title)}</strong>${x.explanation ? `<p class="hd-muted">${esc(x.explanation)}</p>` : ''}</div></td><td>${this.chips(x.support)}</td><td>${this.chips(x.against)}</td></tr>`).join('')}</tbody></table></div>` : '<p class="hd-muted">The model named none.</p>'}</section>` : ''}
                ${r.sources?.length ? `<section class="aa-part"><h3>Source reliability</h3><div class="hd-table-wrap"><table class="hd-table aa-findings"><thead><tr><th>Evidence</th><th>Original source</th><th title="A is reliable, F cannot be judged">Source</th><th title="1 is confirmed, 6 cannot be judged">Information</th><th>Reason</th></tr></thead><tbody>${r.sources.map(x => `<tr><td>${this.chips(x.evidence)}</td><td>${esc(x.origin) || '<span class="hd-muted">Not stated</span>'}</td><td>${esc(x.reliability)}</td><td>${esc(x.credibility)}</td><td>${esc(x.explanation)}</td></tr>`).join('')}</tbody></table></div><p class="hd-muted">Estimated by the model on the Admiralty scale. F and 6 mean that it cannot be judged.</p></section>` : ''}
                ${this.originsHtml()}
                <div class="aa-lists">${names.map(list).join('')}</div>
                <details class="sigma-panel hd-fold aa-origin"><summary>${icon('chevron_right', 'hd-fold-caret')}<strong>Evidence and origin</strong><span class="hd-muted">${plural(r.evidence.length, 'item')} sent</span></summary>
                    <dl class="hd-meta-list">${[['Sent to', run.destination], ['Provider and model', [run.provider, run.model].filter(Boolean).join(' · ') || 'Not reported'], ['Hermes version', run.hermes_version || 'Unknown'], ['Started by', run.owner], ['Duration', run.duration_s ? `${run.duration_s} s` : ''], ['Tokens', this.usageText(run)], ['Conversation in Hermes', { done: 'Deleted, no secure deletion', pending: 'Being deleted', failed: 'Deletion not confirmed', unknown: 'Deletion not confirmed' }[run.cleanup]], ['Run ID', run.run_id], ['Result SHA-256', run.result_sha256]].filter(x => x[1]).map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join('')}
                        <dt>Skills</dt><dd>${r.skills.map(s => `${esc(s.name)} ${esc(s.version)}, ${s.delivery === 'hermes' ? 'loaded by Hermes' : 'sent with the request'}${s.state === 'modified' ? ', changed by you' : ''}, ${s.confirmed ? 'receipt acknowledged' : 'receipt not acknowledged'}`).join('<br>')}${(run.extra_skills || []).map(n => `<br>${esc(n)}, your own skill`).join('')}<br><span class="hd-muted">An acknowledgement shows that the text reached the model, not that the model followed it.</span></dd></dl>
                    <div class="hd-table-wrap"><table class="hd-table"><thead><tr><th>ID</th><th>Evidence</th><th>Source</th></tr></thead><tbody>${r.evidence.map(i => `<tr><td><button type="button" class="mantis-chip hd-mono" data-aa="cite" data-id="${esc(i.id)}">${esc(i.id)}</button></td><td class="cm-break">${esc(i.title)}</td><td>${esc(i.source)}</td></tr>`).join('')}</tbody></table></div></details></section>`;
        }

        /** Which reports count as one source, and why. */
        originsHtml() {
            const same = (this.result.origins || []).filter(g => g.evidence.length > 1), unknown = (this.result.origins || []).filter(g => !g.known).flatMap(g => g.evidence);
            if (!same.length && !unknown.length) return '';
            return notice('', `<strong>Counted as one source or not at all</strong><ul>${same.map(g => `<li>${esc(g.evidence.join(', '))}: one source (${esc(g.why.join(', '))})</li>`).join('')}${unknown.length ? `<li>${esc(unknown.join(', '))}: original source not known, so no confirmation of other evidence</li>` : ''}</ul>`);
        }

        usageText(run) {
            const u = run.usage || {};
            return [u.input && `${number(u.input)} input`, u.cache_read && `${number(u.cache_read)} input from cache`, u.output && `${number(u.output)} output`, u.cost_usd && `about $${u.cost_usd} according to Hermes`].filter(Boolean).join(', ') || 'Not reported by Hermes';
        }

        selection() {
            const box = this.box?.querySelector('[data-aa-all]');
            if (!box) return;
            const can = this.result.findings.filter(f => f.can_add), n = this.chosen.size;
            box.checked = n === can.length; box.indeterminate = n > 0 && n < can.length;
            this.box.querySelector('[data-aa-count]').textContent = n ? `${n} of ${can.length} selected` : `Select all ${plural(can.length, 'finding')}`;
            this.box.querySelector('[data-aa="promote"]').disabled = !n;
            this.box.querySelector('[data-aa-hint]').textContent = n ? '' : 'Select findings to add them';
        }

        on_cite(el) {
            const item = this.result.evidence.find(i => i.id === el.dataset.id);
            if (!item) return;
            const o = item.origin || {}, facts = [['Source', item.source], ['Case', o.case], ['Job', o.job_id], ['Address', o.address], ['File', o.file], ['Record', o.record_id], ['Link', o.url], ['Collected', o.collected_at && formatDate(o.collected_at)]].filter(x => x[1]);
            openModal({ title: `${item.id}: ${item.title}`, body: `<p class="hd-muted ri-note">Exactly as it was sent to Hermes.</p><dl class="hd-meta-list">${facts.map(([k, v]) => `<dt>${k}</dt><dd class="cm-break">${esc(v)}</dd>`).join('')}</dl><pre class="ri-note-text wrap">${esc(item.text)}</pre>` });
        }

        on_download() {
            const link = document.createElement('a');
            link.href = URL.createObjectURL(new Blob([JSON.stringify(this.result, null, 2)], { type: 'application/json' }));
            link.download = `${this.shown}.json`;
            link.click();
            setTimeout(() => URL.revokeObjectURL(link.href), 1000);
        }

        async on_promote() {
            const run = this.shown, findings = this.result.findings.filter(f => this.chosen.has(f.id)), label = f => KINDS.find(k => k[0] === f.kind)[1].replace(/ies$/, 'y').replace(/s$/, '');
            const items = [...findings.map(f => ({ part: 'findings', label: f.title, detail: `${[label(f), f.scope_label, f.standing ? STANDING[f.standing]?.[1] : f.kind === 'indicator' ? '' : BASIS[f.basis]?.[1], LEVEL[f.confidence] && `${LEVEL[f.confidence].toLowerCase()} confidence`].filter(Boolean).join(', ')}`, data: f.id })),
                ...findings.filter(f => f.kind === 'indicator' && IOC_TYPES.includes(f.type)).map(f => ({ part: 'indicators', label: f.title, detail: 'Also as an indicator in the IOC Registry, assessment Unknown', data: f.id, checked: false }))];
            const send = body => request(`/runs/${run}/promote`, 'POST', body);
            const done = () => { this.chosen.clear(); this.load(); };
            window.CaseTools.addToCase({ title: 'Add AI Findings to Case', items, notice: 'Findings are saved as unverified evidence with the label AI-generated, their references, the model and the skill versions. Nothing in the case is overwritten.', open: 'evidence', send, onDone: done,
                ...(this.task === 'threat_attribution' ? { current: this.info } : {}) });
        }

        on_case(el) { window.tiCases?.openCase(el.dataset.id, 'evidence'); }
        on_reload() { this.failed = ''; this.state = null; this.render(); this.load(); }
        on_settings() { window.openSettingsSection?.('agentic-ai'); }
        async on_show(el) { this.shown = el.dataset.id; this.result = null; this.render(); await this.loadResult(); this.render(); this.box.querySelector('.aa-result')?.scrollIntoView({ block: 'start', behavior: 'smooth' }); }
        async on_cancel(el) {
            try { await request(`/runs/${el.dataset.id}/cancel`, 'POST'); } catch (error) { toast(error.message, 'error'); }
            this.load();
        }
        async on_remove(el) {
            const run = this.runs.find(r => r.run_id === el.dataset.id);
            if (!await window.mantisConfirm({ title: 'Delete this analysis?', message: `The run of ${formatDate(run.created_at)} and its result are deleted. Findings that you added to a case stay there.`, confirmText: 'Delete', danger: true })) return;
            try { await request(`/runs/${run.run_id}`, 'DELETE'); toast('Analysis deleted', 'success'); if (this.shown === run.run_id) { this.shown = ''; this.result = null; } } catch (error) { toast(error.message, 'error'); }
            this.load();
        }

        // ---- Selection of evidence ----
        toTop() { this.box.scrollIntoView({ block: 'start' }); }
        async on_select() { this.mode = 'select'; this.problem = ''; this.approved = false; await this.loadEvidence(); }
        on_back() { this.mode = 'home'; this.problem = ''; this.render(); this.load(); }

        async loadEvidence() {
            const before = this.found, keep = this.picked;
            this.found = null; this.evidenceError = '';
            this.renderSelect();
            try {
                const [found, manifest] = await Promise.all([request('/evidence', 'POST', { task: this.task, ...this.target, ...(this.caseId ? { case_id: this.caseId } : {}) }), request('/capabilities')]);
                this.manifest = manifest;
                const old = new Set(before?.groups.flatMap(g => g.items.map(i => i.ref)) || []);
                this.picked = new Set(found.groups.flatMap(g => g.items).filter(i => old.has(i.ref) ? keep.has(i.ref) : i.default).map(i => i.ref));
                this.open ||= new Map(found.groups.slice(0, 1).map(g => [g.kind, true]));
                this.found = found;
            } catch (error) { this.evidenceError = error.message; this.found = before; this.picked = keep; }
            this.renderSelect();
        }

        renderSelect() {
            if (!this.box) return;
            const head = `<div class="hd-action-row aa-head"><div><h2>Select evidence</h2><p class="hd-muted">Only the items that you tick are sent. Click a group to see its items.</p></div><div class="hd-pane-actions">${button('Back', 'arrow_back', 'back')}</div></div>`;
            if (!this.found) { this.box.innerHTML = head + (this.evidenceError ? stateHtml('error', 'The evidence could not be loaded', this.evidenceError, button('Try Again', 'refresh', 'again')) : stateHtml('loading', 'Collecting evidence')); return; }
            const f = this.found, extra = this.manifest?.extra_skills || [], basic = this.manifest?.levels?.[0];
            const group = g => `<details class="sigma-panel hd-fold aa-group" data-aa-group="${esc(g.kind)}" ${this.open.get(g.kind) ? 'open' : ''}><summary>${icon('chevron_right', 'hd-fold-caret')}<input type="checkbox" data-aa-kind="${esc(g.kind)}" aria-label="Select all in ${esc(g.label)}"><strong>${esc(g.label)}</strong><span class="hd-muted" data-aa-n="${esc(g.kind)}"></span></summary>
                <div class="aa-items dark-scroll">${g.items.map(i => `<label class="aa-item"><input type="checkbox" data-aa-ref="${esc(i.ref)}" ${this.picked.has(i.ref) ? 'checked' : ''}><span class="aa-item-main"><span class="cm-break">${esc(i.title)}</span><small>${[i.detail, i.source].filter(Boolean).map(esc).join(' · ')}</small></span><small class="aa-size">${number(i.chars)} characters${i.cut ? ', shortened' : ''}</small></label>`).join('')}</div></details>`;
            this.box.innerHTML = `${head}${this.evidenceError ? notice('error', esc(this.evidenceError)) : ''}
                <div class="aa-tools"><div class="sigma-search-wrap">${icon('search')}<input type="text" class="sigma-search-input" data-aa-filter value="${esc(this.filter)}" placeholder="Filter items" aria-label="Filter items"></div><span class="hd-muted" data-aa-total aria-live="polite"></span></div>
                ${f.groups.length ? `<div class="aa-groups">${f.groups.map(group).join('')}</div>` : stateHtml('empty', 'There is no evidence to send', this.task === 'malware_analysis' ? 'This job has no saved results yet.' : 'Add indicators, samples or evidence to the case first.')}
                ${f.withheld_total ? `<details class="sigma-panel hd-fold"><summary>${icon('chevron_right', 'hd-fold-caret')}<strong>Not offered</strong><span class="hd-muted">${plural(f.withheld_total, 'record')} held back</span></summary><ul class="aa-withheld">${f.withheld.map(w => `<li><span class="cm-break">${esc(w.title)}</span> <small class="hd-muted">${esc(w.reason)}</small></li>`).join('')}</ul></details>` : ''}
                ${this.task === 'malware_analysis' ? `<div class="cm-field aa-case"><span class="cm-label">Evidence of a case <small>Optional, for example related indicators</small></span>${this.caseId ? `<div class="aa-row"><span>${esc(f.info.case || '')} ${esc(f.info.case_name || this.caseName)}</span>${button('Remove Case', 'close', 'nocase')}</div>` : '<div data-aa-case></div>'}</div>` : ''}
                <label class="cm-field"><span class="cm-label">Note for this analysis <small>Optional, sent with the evidence</small></span><textarea class="hd-input" rows="3" maxlength="5000" data-aa-note placeholder="Context or a question for the analysis">${esc(this.note)}</textarea></label>
                ${extra.length ? `<fieldset class="cm-field aa-extra"><legend class="cm-label">Your own Hermes skills <small>Optional, at most 3. Only their instructions are used.</small></legend><div class="hd-checks">${extra.map(s => `<label class="aa-check" title="${esc(s.description)}"><input type="checkbox" data-aa-skill="${esc(s.name)}" ${this.skills.has(s.name) ? 'checked' : ''}> <span>${esc(s.name)}</span></label>`).join('')}</div></fieldset>` : ''}
                ${this.problem ? notice('error', esc(this.problem)) : ''}${basic?.state === 'unavailable' ? notice('warn', esc(basic.text)) : ''}
                <section class="sigma-panel aa-send"><h3>Before you send</h3>
                    <dl class="hd-meta-list"><dt>Size</dt><dd data-aa-size></dd>${(this.state.retention || []).map(r => `<dt>${esc(r.where)}</dt><dd>${esc(r.text)}</dd>`).join('')}<dt>Not sent</dt><dd>The sample, logs, sandbox results and MANTIS keys.</dd></dl>
                    <label class="aa-check"><input type="checkbox" data-aa-approve ${this.approved ? 'checked' : ''}> <span>Send the selected evidence to ${esc(this.state.destination || 'Hermes')}. The provider may charge for the request.</span></label>
                    <div class="aa-row"><span class="hd-muted" data-aa-why aria-live="polite"></span><div class="hd-pane-actions">${button('Show Exact Text', 'visibility', 'preview')}${button(this.busy === 'start' ? 'Starting' : 'Start Analysis', 'play_arrow', 'start', '', true)}</div></div></section>`;
            const mount = this.box.querySelector('[data-aa-case]');
            if (mount) window.CaseTools.caseSelect(mount, { onChange: chosen => { if (chosen) { this.caseId = chosen.id; this.caseName = chosen.name; this.loadEvidence(); } } });
            this.applyFilter();
            this.totals();
        }

        applyFilter() {
            const q = this.filter.trim().toLowerCase();
            this.box.querySelectorAll('.aa-group').forEach(group => {
                let hits = 0;
                group.querySelectorAll('.aa-item').forEach(row => { row.hidden = !!q && !row.textContent.toLowerCase().includes(q); hits += !row.hidden; });
                group.hidden = !!q && !hits;
                if (q && hits) group.open = true;
            });
        }

        totals() {
            if (!this.found || this.mode !== 'select') return;
            const all = this.found.groups.flatMap(g => g.items), chosen = all.filter(i => this.picked.has(i.ref)), chars = chosen.reduce((sum, i) => sum + i.chars, 0) + this.note.trim().length, max = this.found.limits, over = chars > max.chars || chosen.length > max.items;
            for (const g of this.found.groups) {
                const n = g.items.filter(i => this.picked.has(i.ref)).length, box = this.box.querySelector(`[data-aa-kind="${g.kind}"]`);
                box.checked = n === g.items.length; box.indeterminate = n > 0 && n < g.items.length;
                this.box.querySelector(`[data-aa-n="${g.kind}"]`).textContent = `${number(n)} of ${number(g.items.length)}`;
            }
            const total = this.box.querySelector('[data-aa-total]');
            const size = this.found.size, count = (size.fixed + chars + chosen.length * size.per_item) / size.per_token, tokens = number(count >= 1000 ? Math.round(count / 100) * 100 : Math.round(count));
            total.textContent = over ? `Too large: ${plural(chosen.length, 'item')}, ${number(chars)} of ${number(max.chars)} characters. Select less.` : `${plural(chosen.length, 'item')}, about ${tokens} input tokens`;
            this.box.querySelector('[data-aa-size]').textContent = `About ${tokens} input tokens: ${plural(chosen.length, 'item')} with ${number(chars)} characters, plus the instructions of MANTIS and Hermes. This is an estimate, because each model counts differently.`;
            total.classList.toggle('aa-over', over);
            const evidence = chosen.some(i => !i.ref.startsWith('note:')), usable = evidence && !over && !this.busy, level = this.manifest?.levels?.[0];
            this.box.querySelector('[data-aa-why]').textContent = this.busy ? '' : !evidence ? 'Select at least one piece of evidence.' : over ? 'The selection is too large.' : level?.state !== 'available' ? 'Hermes is not ready.' : this.approved ? '' : 'Confirm the destination to start.';
            this.box.querySelector('[data-aa="preview"]').disabled = !usable;
            this.box.querySelector('[data-aa="start"]').disabled = !usable || !this.approved || level?.state !== 'available';
        }

        changed(el) {
            const d = el.dataset;
            if (d.aaRef !== undefined) { this.picked[el.checked ? 'add' : 'delete'](d.aaRef); this.totals(); }
            else if (d.aaKind !== undefined) {
                // Only what the filter shows, so that hidden items are not selected unseen.
                el.closest('.aa-group').querySelectorAll('.aa-item:not([hidden]) [data-aa-ref]').forEach(box => { box.checked = el.checked; this.picked[el.checked ? 'add' : 'delete'](box.dataset.aaRef); });
                this.totals();
            } else if (d.aaApprove !== undefined) { this.approved = el.checked; this.totals(); }
            else if (d.aaSkill !== undefined) { this.skills[el.checked ? 'add' : 'delete'](d.aaSkill); if (this.skills.size > 3) { this.skills.delete(d.aaSkill); el.checked = false; toast('At most 3 own skills can be added.', 'warning'); } }
            else if (d.aaFind !== undefined) { this.chosen[el.checked ? 'add' : 'delete'](d.aaFind); this.selection(); }
            else if (d.aaAll !== undefined) { this.chosen = new Set(el.checked ? this.result.findings.filter(f => f.can_add).map(f => f.id) : []); this.box.querySelectorAll('[data-aa-find]').forEach(box => { box.checked = this.chosen.has(box.dataset.aaFind); }); this.selection(); }
        }

        body() {
            const order = this.found.groups.flatMap(g => g.items.map(i => i.ref)).filter(ref => this.picked.has(ref));
            return { task: this.task, ...this.target, ...(this.caseId ? { case_id: this.caseId } : {}), refs: order, note: this.note, skills: [...this.skills] };
        }

        on_again() { this.loadEvidence(); }
        on_nocase() { this.caseId = null; this.loadEvidence(); }

        async on_preview(el) {
            el.disabled = true;
            try {
                const p = await request('/preview', 'POST', this.body());
                const modal = openModal({ title: 'Exact text of the request', body: `<p class="hd-muted ri-note">About ${number(p.tokens)} input tokens, ${number(p.chars)} characters of MANTIS. Hermes adds a short text of its own. Only the run ID and the random marker differ in the real request.</p><dl class="hd-meta-list"><dt>Goes to</dt><dd>${esc(p.destination)}</dd><dt>Skills</dt><dd>${[...p.skills.map(s => `${s.name} ${s.version}`), ...p.extra.map(s => s.name)].map(esc).join(', ')}, ${p.instructions ? 'sent with the request' : 'loaded by Hermes'}</dd><dt>References</dt><dd>${p.references.map(esc).join('<br>') || 'None'}</dd></dl>
                    ${p.instructions ? `<h4>Instructions</h4><pre class="ri-note-text wrap aa-exact">${esc(p.instructions)}</pre><h4>Request</h4>` : ''}<pre class="ri-note-text wrap aa-exact">${esc(p.request)}</pre>`, footer: `<button type="button" class="sigma-btn-secondary" data-copy>${icon('content_copy')} Copy Text</button>` });
                modal.querySelector('[data-copy]').addEventListener('click', async () => toast(await copyText([p.instructions, p.request].filter(Boolean).join('\n\n')) ? 'Text copied' : 'The text could not be copied', 'info'));
            } catch (error) { toast(error.message, 'error'); }
            this.totals();
        }

        async on_start(el, again = false) {
            if (this.busy) return;
            this.busy = 'start'; this.problem = '';
            const send = this.box.querySelector('[data-aa="start"]');
            send.disabled = true;
            try {
                await request('/analyses', 'POST', { ...this.body(), approved: this.state.destination, again });
                this.busy = ''; this.mode = 'home'; this.approved = false;
                await this.load();
                this.render();
                this.toTop();
            } catch (error) {
                this.busy = '';
                if (error.repeated && await window.mantisConfirm({ title: 'Send this evidence again?', message: error.message, confirmText: 'Send Again' })) return this.on_start(el, true);
                if (!error.repeated) { this.problem = error.message; try { this.state = await request('/status'); } catch { /* the message above says what happened */ } this.approved = false; }
                this.renderSelect();
            }
        }
    }

    /** `target`: { job_id, sample_index } or { case_id }. The view of a job or case keeps its selection while MANTIS is open. */
    function mount(box, task, target, info = {}) {
        const key = JSON.stringify([task, target]);
        let view = views.get(key);
        if (!view) {
            view = new View({ task, target, info });
            views.set(key, view);
            if (views.size > 20) views.delete(views.keys().next().value);
        }
        view.info = info;
        if (box.dataset.aaKey !== key) { delete box.dataset.aaReady; box.dataset.aaKey = key; }
        view.attach(box);
        return view;
    }
    document.addEventListener('mantis:user-changed', () => { views.forEach(view => { clearTimeout(view.timer); view.watcher?.disconnect(); view.loadId += 1; }); views.clear(); });
    window.AgenticAnalysis = { mount };
})();

// Investigation report of a case: choose sections, review and edit the text, then export it (backend/ti_report.py).
(function () {
    const { escapeHtml: esc, icon, openModal, stateHtml } = window.MantisUtils, { api, submit, button, toast, number } = window.CaseTools;
    const SECTIONS = { summary: 'Executive Summary', background: 'Investigation Background', findings: 'Analyst Findings', iocs: 'Indicators of Compromise', samples: 'Malware Samples', ttps: 'MITRE ATT&CK Techniques', evidence: 'Evidence and References', related: 'Related Cases', visualizations: 'Visualizations', timeline: 'Investigation Timeline', conclusions: 'Conclusions and Recommendations' };
    const DRAFTED = { summary: 'Executive Summary', conclusions: 'Conclusions and Recommendations' };

    async function open(info) {
        const modal = openModal({ title: 'Generate Report', tag: `<span class="hd-muted hd-mono">${esc(info.case_id)}</span>`, body: stateHtml('loading', 'Reading the case'), footer: '<span></span>' });
        modal.classList.add('mantis-modal-wide');
        const body = modal.querySelector('.mantis-modal-body'), foot = modal.querySelector('.sigma-modal-footer');
        let first, docs;
        try { [first, docs] = await Promise.all([api(`/cases/${info.id}/report`, 'POST', {}), window.MantisStudio.api.list('', info.id)]); } catch (error) { body.innerHTML = stateHtml('error', 'The case could not be read', error.message); return; }
        if (!modal.isConnected) return;
        const chosen = { sections: Object.keys(SECTIONS).filter(k => first.included.includes(k) && k !== 'timeline'), defang: true, include_empty: false, visualizations: docs.items.map(d => d.id) };

        function configure() {
            body.innerHTML = `<div class="cm-form"><p class="hd-muted">The report uses only what is saved in this case. You can edit it before you export it.</p><fieldset class="cm-checks"><legend>Sections</legend>${Object.entries(SECTIONS).map(([key, name]) => `<label class="hd-check"><input type="checkbox" name="section" value="${key}" ${chosen.sections.includes(key) ? 'checked' : ''}> <span>${esc(name)}${first.empty.includes(key) ? ` <small class="hd-muted">${key === 'conclusions' ? 'write it in the next step' : 'nothing recorded'}</small>` : ''}</span></label>`).join('')}</fieldset>
                ${docs.items.length ? `<fieldset class="cm-checks"><legend>Visualizations to include</legend>${docs.items.map(d => `<label class="hd-check"><input type="checkbox" name="doc" value="${d.id}" ${chosen.visualizations.includes(d.id) ? 'checked' : ''}> <span>${esc(d.title)}</span></label>`).join('')}<p class="hd-muted">The report includes Mermaid, Markdown, and available saved figures. Legacy documents appear with their captions.</p></fieldset>` : ''}
                <fieldset class="cm-checks"><legend>Options</legend><label class="hd-check"><input type="checkbox" name="defang" ${chosen.defang ? 'checked' : ''}> <span>Defang network indicators</span></label><label class="hd-check"><input type="checkbox" name="include_empty" ${chosen.include_empty ? 'checked' : ''}> <span>Include selected sections without content</span></label></fieldset><p class="hd-alert error cm-error" role="alert" hidden></p></div>`;
            foot.innerHTML = `${button('Cancel', '', 'data-modal-close')}${button('Create Report', 'article', 'data-build', 'primary')}`;
            foot.querySelector('[data-build]').addEventListener('click', event => submit(modal, event.currentTarget, async () => {
                const values = name => [...body.querySelectorAll(`[name="${name}"]:checked`)].map(el => el.value);
                Object.assign(chosen, { sections: values('section'), visualizations: values('doc').map(Number), defang: values('defang').length > 0, include_empty: values('include_empty').length > 0 });
                if (!chosen.sections.length) throw new Error('Select at least one section.');
                const report = await api(`/cases/${info.id}/report`, 'POST', chosen);
                if (modal.isConnected) edit(report.markdown, report.figures || []);
            }));
        }

        function edit(text, figures) {
            const original = text;
            body.innerHTML = `<div class="cm-form"><div class="hd-action-row"><div class="mantis-tabs ti-switch" role="group" aria-label="View"><button type="button" class="active" aria-pressed="true" data-view="preview">${icon('visibility')} Preview</button><button type="button" aria-pressed="false" data-view="write">${icon('edit')} Edit</button></div><button type="button" class="sigma-btn-secondary" id="ti-report-ai">${icon('auto_awesome')} Draft Summary with AI</button></div>
                <p class="hd-alert error cm-error" role="alert" hidden></p><div class="cm-paper mantis-md" data-preview data-theme="neutral"></div><textarea class="hd-input hd-mono cm-source dark-scroll" spellcheck="false" aria-label="Report in Markdown" hidden></textarea></div>`;
            const source = body.querySelector('textarea'), preview = body.querySelector('[data-preview]');
            source.value = text;
            const draw = async () => {
                await window.tiCases.renderMarkdown(preview, source.value);
                for (const figure of figures) {
                    const placeholder = preview.querySelector(`a[href="#${figure.anchor}"]`);
                    if (!placeholder) continue;
                    const image = document.createElement('img');
                    image.src = 'data:image/png;base64,' + figure.png;
                    image.alt = figure.title;
                    image.style.cssText = 'display:block;max-width:100%;max-height:180mm;object-fit:contain;margin:auto';
                    placeholder.replaceWith(image);
                }
            };
            let drawing = draw();
            foot.innerHTML = `${button('Back', 'arrow_back', 'data-back')}${button('Copy', 'content_copy', 'data-copy')}${button('Download Markdown', 'download', 'data-md')}${button('Print or Save as PDF', 'picture_as_pdf', 'data-pdf', 'primary')}`;
            body.querySelectorAll('[data-view]').forEach(b => b.addEventListener('click', () => {
                body.querySelectorAll('[data-view]').forEach(x => { x.classList.toggle('active', x === b); x.setAttribute('aria-pressed', String(x === b)); });
                const write = b.dataset.view === 'write';
                source.hidden = !write; preview.hidden = write;
                if (write) source.focus(); else drawing = draw();
            }));
            foot.querySelector('[data-back]').addEventListener('click', async () => { if (source.value === original || await window.mantisConfirm({ title: 'Discard edits', message: 'Going back discards your changes to this report.', confirmText: 'Discard', danger: true })) configure(); });
            foot.querySelector('[data-copy]').addEventListener('click', async () => toast(await window.MantisUtils.copyText(source.value) ? 'Copied' : 'The text could not be copied', 'info'));
            foot.querySelector('[data-md]').addEventListener('click', () => window.MantisStudio.downloadBlob(new Blob([source.value], { type: 'text/markdown;charset=utf-8' }), `${info.case_id}-report.md`));
            foot.querySelector('[data-pdf]').addEventListener('click', event => submit(modal, event.currentTarget, async () => { drawing = draw(); await drawing; await print(info, preview); }));
            body.querySelector('#ti-report-ai').addEventListener('click', event => {
                const control = event.currentTarget, shared = chosen.sections.filter(k => ['background', 'findings', 'iocs', 'samples', 'ttps', 'evidence'].includes(k));
                submit(modal, control, async () => {
                    if (!shared.length) throw new Error('The report has no section that AI could summarize.');
                    if (!await window.mantisConfirm({ title: 'Send case content to the AI provider', message: `The text of these sections is sent to the AI provider set up in MANTIS: ${shared.map(k => SECTIONS[k]).join(', ')}. Files, email addresses with passwords and access keys are not sent.`, confirmText: 'Send and Draft' })) return;
                    const draft = await api(`/cases/${info.id}/report/draft`, 'POST', { sections: shared });
                    if (!modal.isConnected) return;
                    source.value = Object.entries(draft).reduce((md, [key, part]) => insert(md, DRAFTED[key], part), source.value);
                    drawing = draw();
                    toast('Draft added. Check every statement before you export the report.', 'info');
                });
            });
            window.MantisAIGate?.apply();
        }
        configure();
    }

    /** Adds the draft below what a section already says. A missing section is created in its usual place. */
    function insert(markdown, title, part) {
        const text = `### AI-assisted draft\n\n${part}`, at = markdown.indexOf(`\n## ${title}\n`);
        if (at < 0) return title === DRAFTED.summary && markdown.includes('\n## ') ? markdown.replace('\n## ', () => `\n## ${title}\n\n${text}\n\n## `) : `${markdown.trimEnd()}\n\n## ${title}\n\n${text}\n`;
        const next = markdown.indexOf('\n## ', at + 4), end = next < 0 ? markdown.length : next;
        return `${markdown.slice(0, end).trimEnd().replace(/\n+Nothing is recorded for this section\.$/, '')}\n\n${text}\n${markdown.slice(end)}`;
    }

    const CSS = `@page { size: A4; margin: 18mm 15mm 20mm; @bottom-left { content: "CASEID"; font: 8pt 'Plus Jakarta Sans', sans-serif; color: #64748b; } @bottom-right { content: "Page " counter(page) " of " counter(pages); font: 8pt 'Plus Jakarta Sans', sans-serif; color: #64748b; } }
        body { margin: 0; color: #1e293b; background: #fff; font: 10pt/1.55 'Plus Jakarta Sans', system-ui, sans-serif; overflow-wrap: anywhere; } h1 { margin: 0 0 10pt; font-size: 20pt; line-height: 1.25; color: #0f172a; } h2 { margin: 20pt 0 6pt; padding-bottom: 3pt; border-bottom: 1px solid #cbd5e1; font-size: 13.5pt; color: #0f172a; } h3 { margin: 13pt 0 4pt; font-size: 11pt; } h4, h5, h6 { margin: 10pt 0 3pt; font-size: 10pt; } h1, h2, h3, h4, h5, h6 { break-after: avoid; } p { margin: 0 0 7pt; }
        table { width: 100%; margin: 6pt 0 10pt; border-collapse: collapse; font-size: 8.5pt; } thead { display: table-header-group; } tr { break-inside: avoid; } th, td { padding: 4pt 6pt; border: 1px solid #cbd5e1; text-align: left; vertical-align: top; } th { background: #f1f5f9; } td { min-width: 34pt; } code, pre { font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 8.5pt; } pre { padding: 8pt; border: 1px solid #e2e8f0; background: #f8fafc; white-space: pre-wrap; } blockquote { margin: 6pt 0; padding-left: 9pt; border-left: 2px solid #94a3b8; color: #475569; } a { color: #1e40af; } .cm-diagram { margin: 8pt 0; break-inside: avoid; text-align: center; } .cm-diagram svg { max-width: 100%; height: auto; max-height: 210mm; }`;
    /** Prints the reviewed preview from a hidden frame. The browser offers "Save as PDF" as a printer. */
    async function print(info, preview) {
        const frame = document.createElement('iframe');
        frame.title = 'Report';
        frame.className = 'cm-print';
        document.body.appendChild(frame);
        const doc = frame.contentDocument, fonts = document.querySelector('link[rel="stylesheet"][href$="workspace-fonts.css"]');
        doc.open();
        doc.write(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>${esc(info.case_id)} ${esc(info.name)}</title>${fonts ? `<link rel="stylesheet" href="${esc(fonts.href)}">` : ''}<style>${CSS.replace('CASEID', `${info.case_id}, generated ${new Date().toISOString().slice(0, 10)} with MANTIS`)}</style></head><body>${preview.innerHTML}</body></html>`);
        doc.close();
        const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
        await wait(300);
        await Promise.race([doc.fonts.ready, wait(2500)]);
        await Promise.race([Promise.allSettled([...doc.images].map(img => img.decode())), wait(2500)]);
        frame.contentWindow.addEventListener('afterprint', () => setTimeout(() => frame.remove(), 500));
        frame.contentWindow.focus();
        frame.contentWindow.print();
    }
    window.CaseReport = { open };
})();

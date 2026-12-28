// Static triage: facts about a stored file, shown in Binary Lab and in the Malware Repository.
(function () {
    const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
    const count = value => Number(value || 0).toLocaleString();
    const mono = value => `<span class="hd-mono">${esc(value)}</span>`;
    const facts = rows => `<dl class="hd-meta-list">${rows.filter(row => row[1]).map(([name, value]) => `<dt>${name}</dt><dd>${value}</dd>`).join('')}</dl>`;
    const more = (title, total, body, open = false) => total ? `<details class="st-more"${open ? ' open' : ''}><summary>${title} <span class="hd-muted">${count(total)}</span></summary>${body}</details>` : '';
    const lines = values => `<ul class="st-lines">${values.map(value => `<li>${esc(value)}</li>`).join('')}</ul>`;
    const listed = (values, total) => lines(values) + (total > values.length ? `<p class="hd-muted">The first ${count(values.length)} of ${count(total)} are listed.</p>` : '');

    function html(d) {
        const { badge, formatBytes } = window.MantisUtils;
        const s = d.strings;
        const parsed = d.format !== 'Other' && !d.error;
        const sections = d.sections.length ? `<h4 class="mantis-section">Sections</h4><div class="hd-table-wrap"><table class="hd-table st-sections"><thead><tr><th>Name</th><th>Size in file</th><th>Size in memory</th><th>Entropy</th><th>Access</th></tr></thead><tbody>${d.sections.map(x => `<tr>
            <td>${mono(x.name || '(no name)')}</td><td>${esc(formatBytes(x.raw_size) || '0 B')}</td><td>${esc(formatBytes(x.virtual_size) || '0 B')}</td><td>${Number(x.entropy).toFixed(2)}</td><td>${['Read', x.writable && 'write', x.executable && 'execute'].filter(Boolean).join(', ')}</td></tr>`).join('')}</tbody></table></div>` : '';
        const groups = [['URLs', s.urls], ['Host names', s.hosts], ['IP addresses', s.addresses], ['Registry paths', s.registry], ['File paths', s.paths]].filter(([, g]) => g.total);
        return `<p class="hd-muted">MANTIS read the file on this server and did not run it. These facts are leads and not a verdict.</p>
            ${d.error ? `<div class="hd-alert error">${esc(d.error)}</div>` : ''}
            ${d.notes.length ? `<h4 class="mantis-section">Worth a look</h4><ul class="st-notes">${d.notes.map(n => `<li>${badge(n.level === 'medium' ? 'medium' : 'status', n.level === 'medium' ? 'Unusual' : 'Note')} <span>${esc(n.text)}</span></li>`).join('')}</ul>` : ''}
            <h4 class="mantis-section">File</h4>${facts([
                ['Format', esc([d.format === 'Other' ? 'Not an executable format that MANTIS reads' : d.format, d.kind, d.architecture, d.managed && '.NET'].filter(Boolean).join(', '))],
                ['Size', `${esc(formatBytes(d.size) || '0 B')} (${count(d.size)} bytes)`], ['Entropy', `${Number(d.entropy).toFixed(2)} of 8`],
                ['Compiled', d.compiled ? `${esc(d.compiled.replace('T', ' ').replace('Z', ' UTC'))} <span class="hd-muted">${esc(d.compiled_note)}</span>` : esc(d.compiled_note || '')],
                ['Signature', esc(d.signature || '')], ['Packer', esc(d.packer || '')], ['PDB path', d.pdb_path ? mono(d.pdb_path) : ''],
                ['SHA-256', mono(d.sha256)], ['SHA-1', mono(d.sha1)], ['MD5', mono(d.md5)], ['Imphash', d.imphash ? mono(d.imphash) : ''], ['Rich header', d.rich_hash ? mono(d.rich_hash) : ''],
            ])}
            ${sections}
            ${d.api_groups.length ? `<h4 class="mantis-section">Notable imports</h4><p class="hd-muted">Normal programs also import these functions.</p>${facts(d.api_groups.map(g => [esc(g.name), esc(g.functions.join(', '))]))}` : ''}
            ${parsed ? `<h4 class="mantis-section">Imports and exports</h4>${more('Imported functions', d.import_count, d.imports.map(x => `<h5 class="st-library">${esc(x.library)} <span class="hd-muted">${count(x.count)}</span></h5>${x.functions.length ? listed(x.functions, x.count) : ''}`).join(''))}
                ${more('Exported functions', d.export_count, listed(d.exports, d.export_count))}${d.import_count || d.export_count ? '' : '<p class="hd-muted">None found.</p>'}` : ''}
            <h4 class="mantis-section">Text in the file</h4>${groups.map(([title, g]) => more(title, g.total, listed(g.values, g.total), g.total <= 12)).join('') || '<p class="hd-muted">No addresses or paths found. They can be packed or encrypted.</p>'}
            <p class="hd-muted">${count(s.count)} strings read.${s.common_hidden ? ` ${count(s.common_hidden)} common addresses of vendors and certificate authorities are left out.` : ''}${s.partial ? ' Only the first 32 MB were searched.' : ''}</p>`;
    }

    /** Opens the dialog and loads the facts from `path`. */
    async function open(path, title) {
        const { openModal, stateHtml } = window.MantisUtils;
        const modal = openModal({ title: 'Static Triage', body: `<p class="st-title">${esc(title)}</p><div class="st-body">${stateHtml('loading', 'Reading the file')}</div>`,
            footer: '<button type="button" class="sigma-btn-secondary" data-modal-close>Close</button>' });
        const body = modal.querySelector('.st-body');
        try {
            const res = await fetch(`${typeof API_BASE === 'string' ? API_BASE : ''}${path}`);
            const data = await res.json().catch(() => ({}));
            if (!res.ok) throw new Error(typeof data.detail === 'string' ? data.detail : `The request failed (HTTP ${res.status}).`);
            body.innerHTML = html(data);
        } catch (error) {
            body.innerHTML = `<div class="hd-alert error">${esc(error.message === 'Failed to fetch' ? 'MANTIS could not be reached.' : error.message)}</div>`;
        }
    }

    window.StaticTriage = { open, html };
})();

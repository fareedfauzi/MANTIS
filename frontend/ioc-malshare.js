/**
 * MalShare results of an IOC lookup: the repository record of one file, or a list of records for a keyword.
 * A record says that MalShare stores the file. It is no verdict, and MalShare says that not all of its files are malicious.
 */
(() => {
    const M = window.MantisUtils, esc = M.escapeHtml, icon = M.icon;
    const { rows, more, table, copyBtn, list, plain, has, count } = window.IocVirusTotal.ui;
    const SIZE = 10, NONE = 'Not reported';
    const HASH = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i;
    const KIND = { 32: 'MD5', 40: 'SHA-1', 64: 'SHA-256' };
    const MATCH = { hash: 'Hash', filename: 'File name', source: 'Source', file_type: 'File type' };

    const known = value => has(value) && !/^(n\/a|unknown|none|\[\]|\{\})$/i.test(String(value)) ? String(value) : '';
    const stamp = value => { const t = typeof value === 'number' ? value : Date.parse(value || ''); return Number.isFinite(t) ? window.IocThreatFox.utc(new Date(t).toISOString()) : ''; };
    const code = (value, label) => ({ html: `<code>${esc(value)}</code>${copyBtn(value, label)}` });
    const names = values => ({ html: `<ul class="vtr-names">${values.slice(0, 30).map(v => `<li><code>${esc(v)}</code></li>`).join('')}</ul>${values.length > 30 ? `<small>${count(values.length - 30, 'more entry', 'more entries')} in the saved response</small>` : ''}` });
    const page = hash => HASH.test(hash || '') ? `https://malshare.com/sample.php?action=detail&hash=${hash.toLowerCase()}` : '';

    /** The record of a hash lookup. Earlier versions of MANTIS saved fewer fields. */
    function sampleOf(data) {
        const s = plain(plain(data.normalized).sample), old = plain(list(data.data)[0]), pick = (...keys) => keys.map(k => known(s[k]) || known(old[k])).find(Boolean) || '';
        const all = (many, one) => list(s[many]).length ? s[many].map(String) : [known(s[one]) || known(old[one])].filter(Boolean);
        const found = { md5: pick('md5'), sha1: pick('sha1'), sha256: pick('sha256'), ssdeep: pick('ssdeep'), type: pick('file_type'), added: pick('added'), filenames: all('filenames', 'filename'), sources: all('sources', 'sample_source') };
        return found.md5 || found.sha1 || found.sha256 ? found : null;
    }
    /** Unix seconds are shown as a date, any other value as MalShare sent it. */
    const added = value => /^\d{10}$/.test(value) ? stamp(Number(value) * 1000) : value;
    const matchText = (match, indicator) => match.exact === true ? `Yes, ${KIND[indicator.length] || 'hash'}` : match.exact === false ? 'MalShare did not repeat this hash' : 'Not recorded by this version of the lookup';

    const button = hash => `<button type="button" class="sigma-btn-secondary hd-small malshare-download" data-hash="${esc(hash)}">${icon('download')} Download Sample</button>`;
    const provenance = (data, at, method, url) => `${rows([['Provider', 'MalShare'], ['Lookup method', method], ['Collected by MANTIS', stamp(data.collected_at || at)],
            ['Answer', data.from_cache === true ? 'Saved answer of an earlier lookup' : data.collected_at ? 'Requested for this lookup' : ''],
            ['Original record', url ? { html: `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">Open in MalShare</a> <small>may need a MalShare account</small>` } : '']])}`;
    const card = (title, symbol, html, attrs = '') => ({ title, icon: symbol, html: `<div class="vtr vt-details-grid"${attrs}>${html}</div>` });

    function single(data, sample, { indicator, at }) {
        const match = plain(plain(data.normalized).match), hash = sample.sha256 || sample.sha1 || sample.md5;
        const hashes = [['MD5', sample.md5], ['SHA-1', sample.sha1], ['SHA-256', sample.sha256]].filter(([, v]) => v);
        const extra = rows([['File names', sample.filenames.length ? names(sample.filenames) : ''], ['Added to MalShare', added(sample.added)], ['Reported sources', sample.sources.length ? names(sample.sources) : ''], ['SSDEEP', sample.ssdeep ? code(sample.ssdeep, 'SSDEEP') : '']]);
        return [card('Sample Overview', 'description', `${rows([['File type', sample.type || NONE], ['In the repository', 'Yes'], ['Exact match', matchText(match, String(indicator || ''))], ['Matching records', match.records > 1 ? String(match.records) : '']])}
                <p class="vtr-note">MalShare stores this file. Its files are unverified and not all of them are malicious, so this is context and no verdict.</p>
                <div class="vtr-rel-head aip-period"><button type="button" class="sigma-btn-secondary hd-small" data-msh="case">${icon('add')} Add to Case</button>${button(hash)}<span class="malshare-download-status vtr-note" role="status"></span></div>`),
            card('Cryptographic Hashes', 'fingerprint', rows(hashes.map(([label, value]) => [label, code(value, label), true]))),
            ...(extra ? [card('Additional Metadata', 'info', `${extra}${sample.sources.length ? '<p class="vtr-note">A source is where MalShare says the file came from. MANTIS does not open it.</p>' : ''}`)] : []),
            card('Source and Provenance', 'database', provenance(data, at, 'File details by hash', page(hash)))];
    }

    // ---- Keyword and file type searches ----
    const views = new WeakMap();
    function recordsOf(data) {
        const found = list(data.results).length ? data.results : list(data.data);
        return found.map(r => {
            const s = plain(r?.sample), value = known(r?.value) || known(s.sha256) || known(s.sha1) || known(s.md5) || known(r?.sha256) || known(r?.hash) || known(r?.sha1) || known(r?.md5);
            return { value, match: MATCH[r?.match || (data.file_type ? 'file_type' : '')] || 'Other field', name: list(s.filenames)[0] || known(s.filename) || known(r?.file_name), type: known(s.file_type) || (known(r?.file_type) !== 'Search Result' ? known(r?.file_type) : ''), added: known(s.added) };
        }).filter(r => r.value);
    }
    function results(data) {
        const all = recordsOf(data), pages = Math.max(1, Math.ceil(all.length / SIZE)), at = Math.min(views.get(data) || 1, pages), from = (at - 1) * SIZE;
        const nav = (n, label, off) => `<button type="button" class="sigma-btn-secondary hd-small" data-msh="page" data-page="${n}"${off ? ' disabled' : ''}>${label}</button>`;
        return `${table(['Record', 'Matched', 'File type', ''], all.slice(from, from + SIZE).map(r => `<tr><td><span class="vtr-mono">${esc(r.value)}</span>${copyBtn(r.value, 'value')}${r.name ? `<small class="tfx-desc">${esc(r.name)}</small>` : ''}</td><td>${esc(r.match)}</td><td>${esc(r.type || NONE)}</td>
                <td>${HASH.test(r.value) ? `<a href="${page(r.value)}" target="_blank" rel="noopener noreferrer">Open in MalShare</a>` : ''}</td></tr>`).join(''))}
            ${pages > 1 ? `<div class="sigma-pagination-bar otr-pager" style="display:flex"><span class="sigma-pagination-info">Showing ${from + 1}-${Math.min(from + SIZE, all.length)} of ${count(all.length, 'record')}</span><div class="sigma-pagination-controls">${nav(at - 1, 'Prev', at === 1)}<span>Page ${at} of ${pages}</span>${nav(at + 1, 'Next', at === pages)}</div></div>` : ''}
            <p class="vtr-note">${data.total > all.length ? `MalShare returned ${Number(data.total).toLocaleString()} records, and the first ${all.length} are kept. ` : ''}A matching file name or source does not name a malware family.</p>`;
    }

    function sections(data, context) {
        const isHash = HASH.test(context.indicator || ''), sample = isHash || !list(data.results).length ? sampleOf(data) : null;
        if (sample && (isHash || plain(data.normalized).sample)) return single(data, sample, context);
        if (!recordsOf(data).length) return [];
        return [card('Matching Records', 'list_alt', results(data), ' data-msh-part="results"'), card('Source and Provenance', 'database', provenance(data, context.at, data.file_type ? 'Files of this type from the past 24 hours' : 'Search in hashes, sources and file names', ''))];
    }

    document.addEventListener('click', event => {
        const target = event.target.closest?.('[data-msh]');
        if (!target) return;
        const block = target.closest('.result-block'), run = window.IocSearch.runFor(block), data = run.results.malshare;
        if (target.dataset.msh === 'page') { views.set(data, Number(target.dataset.page)); block.querySelector('[data-msh-part="results"]').innerHTML = results(data); return; }
        const T = window.CaseTools, s = sampleOf(data), at = data.collected_at || run.sources.get('malshare')?.at, match = plain(plain(data.normalized).match);
        const snapshot = Object.fromEntries([['Matched hash', run.indicator], ['Exact match', match.exact === true ? 'Yes' : match.exact === false ? 'Not confirmed' : ''], ['MD5', s.md5], ['SHA-1', s.sha1], ['SHA-256', s.sha256], ['SSDEEP', s.ssdeep], ['File type', s.type], ['File names', s.filenames.join(', ')], ['Added to MalShare', added(s.added)], ['Reported sources', s.sources.join(', ')],
            ['Meaning', 'Stored in the MalShare repository. This is no verdict.']].filter(([, v]) => has(v)).map(([k, v]) => [k, String(v).slice(0, 1000)]));
        T.addToCase({ open: 'indicators', items: [T.iocItem(run.indicator, 'One indicator for this file. Its other hashes are part of the evidence. A new indicator starts with the assessment Unknown, and an existing one keeps its assessment.'),
            T.evidenceItem({ kind: 'intelligence', title: `MalShare record of ${run.indicator}`, source: 'MalShare', record_id: `malshare:${s.sha256 || s.sha1 || s.md5}`, url: page(s.sha256 || s.sha1 || s.md5), published_at: '', collected_at: at ? new Date(at).toISOString() : undefined, snapshot })] });
    });

    // ---- The existing sample download, with the confirmation and the protected archive of the Sample Downloader ----
    document.addEventListener('click', event => {
        const start = event.target.closest?.('.malshare-download');
        if (!start) return;
        const status = start.parentElement.querySelector('.malshare-download-status'), hash = start.dataset.hash, key = localStorage.getItem('ioc_malshare_key') || '', ready = window.MantisApiKeysUI.keyState('malshare').usable;
        const modal = M.openModal({ title: 'Download Sample from MalShare', body: `<p class="vtr-mono" style="overflow-wrap:anywhere">${esc(hash)}</p><p>You get one encrypted ZIP archive. Password: <code class="hd-mono">infected</code>. The hash is disclosed to MalShare, and MANTIS does not open the file.</p>
            <label class="hd-check"><input type="checkbox" data-consent> <span>I am authorized to handle this sample and will open it only in an isolated analysis environment.</span></label><p class="hd-muted" data-reason role="status">${ready ? 'Confirm the safe handling to start the download.' : 'Add your MalShare API key in Settings first.'}</p>`,
            footer: '<button type="button" class="sigma-btn-secondary" data-modal-close>Cancel</button><button type="button" class="sigma-btn-primary" data-go disabled>Download</button>' });
        const go = modal.querySelector('[data-go]');
        modal.querySelector('[data-consent]').addEventListener('change', e => { go.disabled = !e.target.checked || !ready; modal.querySelector('[data-reason]').textContent = !ready ? 'Add your MalShare API key in Settings first.' : e.target.checked ? '' : 'Confirm the safe handling to start the download.'; });
        go.addEventListener('click', async () => {
            modal.mantisClose(true);
            start.disabled = true;
            status.textContent = 'Downloading';
            try {
                const response = await fetch(`${API_BASE}/api/malshare/download`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ file_hash: hash, malshare_key: key, protected: true }) });
                if (!response.ok) { const detail = (await response.json().catch(() => ({}))).detail; throw new Error(typeof detail === 'string' ? detail : response.status === 404 ? 'MalShare could not deliver this sample.' : `The download failed (HTTP ${response.status}).`); }
                const url = URL.createObjectURL(await response.blob()), link = Object.assign(document.createElement('a'), { href: url, download: `malshare_${hash}.zip` });
                document.body.appendChild(link); link.click(); link.remove();
                setTimeout(() => URL.revokeObjectURL(url), 10000);
                status.textContent = 'Saved as a protected archive';
            } catch (error) { status.textContent = error instanceof TypeError ? 'MANTIS could not be reached.' : error.message; }
            start.disabled = false;
        });
    });

    window.IocMalShare = { sections };
})();

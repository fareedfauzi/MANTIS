/**
 * ThreatFox results of an IOC lookup. Records are shown one by one as ThreatFox reported them.
 * Two records are the same only when they have the same ThreatFox ID.
 */
(() => {
    const M = window.MantisUtils, esc = M.escapeHtml, icon = M.icon;
    const { rows, more, table, copyBtn, external, list, plain, has, count, sentence } = window.IocVirusTotal.ui;

    const THREATS = { botnet_cc: ['Botnet C2', 'critical'], payload_delivery: ['Payload delivery', 'high'], payload: ['Payload', 'high'], cc_skimming: ['Credit card skimming', 'high'] };
    const TYPES = { 'ip:port': 'IP address and port', domain: 'Domain', url: 'URL', md5_hash: 'MD5 hash', sha1_hash: 'SHA-1 hash', sha256_hash: 'SHA-256 hash', sha3_384_hash: 'SHA3-384 hash', envelope_from: 'Sender address (envelope)', body_from: 'Sender address (body)' };
    const threatOf = r => THREATS[r.threat_type] || [r.threat_type ? sentence(r.threat_type) : 'Not classified', 'neutral'];
    const familyOf = r => r.malware_printable || r.malware || '';
    const aliasesOf = r => (Array.isArray(r.malware_alias) ? r.malware_alias : String(r.malware_alias || '').split(',')).map(a => String(a).trim()).filter(a => a && !/^(none|null)$/i.test(a));
    const tagsOf = r => list(r.tags).map(String).filter(Boolean);

    /** Provider dates are UTC and stay UTC. A value in another form is shown as received. */
    function utc(value) {
        const m = /^(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d)(?::\d\d)?(?:\.\d+)?\s*(UTC|Z)?$/i.exec(String(value || '').trim());
        if (!m) return String(value || '');
        return `${m[3]} ${['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][m[2] - 1]} ${m[1]}, ${m[4]}:${m[5]}${m[6] ? ' UTC' : ''}`;
    }
    const collected = at => at ? utc(new Date(at).toISOString()) : '';

    /** A missing confidence is not zero. */
    const confidenceOf = r => has(r.confidence_level) && Number.isFinite(Number(r.confidence_level)) ? Number(r.confidence_level) : null;
    const CONFIDENCE = 'How sure the reporter was about the record. It is neither a severity nor a probability that the indicator is malicious.';
    const confidence = (low, high = low) => low === null ? '<span class="vtr-na">Not reported</span>'
        : `<span class="tfx-confidence" title="${CONFIDENCE}">${low === high ? low : `${low} to ${high}`}% <i aria-hidden="true"><b style="width:${Math.max(0, Math.min(100, high))}%"></b></i></span>`;

    const hostOf = value => { try { return new URL(value).hostname.replace(/^\[|\]$/g, '').toLowerCase(); } catch (_) { return ''; } };
    /** How a record relates to the searched value. ThreatFox searches for text, so an IP address also finds longer ones. */
    function matchOf(record, indicator, type) {
        const ioc = String(record.ioc || '').trim().toLowerCase(), wanted = String(indicator || '').trim().toLowerCase();
        if (type === 'keyword') return 'keyword';
        if (!wanted || ioc === wanted) return 'exact';
        if (type === 'hash') return 'sample';
        if (ioc.replace(/^\[(.+)\]:\d+$/, '$1').replace(/^([^:]+):\d+$/, '$1') === wanted || hostOf(ioc) === wanted) return 'host';
        return 'partial';
    }
    const MATCHES = { exact: ['Exact match', 'The record has the searched value.'], host: ['Same host', 'The record adds a port or a URL path to the searched host.'],
        sample: ['Linked to this hash', 'ThreatFox links the searched file hash to this indicator.'], keyword: ['Search result', 'Found by tag or malware family.'], partial: ['Text match only', 'The value only contains the searched text. It is a different indicator.'] };

    /** All records of a response, each ThreatFox ID once. Handles responses saved by earlier versions. */
    function recordsOf(data) {
        const raw = Array.isArray(data?.data) ? data.data : data?.data?.ioc ? [data.data] : data?.ioc ? [data] : [], seen = new Set();
        return raw.filter(r => {
            if (!r || typeof r !== 'object') return false;
            const key = has(r.id) ? `id:${r.id}` : JSON.stringify(r);
            return !seen.has(key) && seen.add(key);
        });
    }

    function link(url, label, ioc) {
        const safe = M.safeUrl(url);
        if (!safe) return url ? esc(url) : '';
        // A reference on the reported host itself is shown, but not as a link.
        const host = hostOf(safe), reported = hostOf(ioc) || String(ioc || '').replace(/:\d+$/, '').toLowerCase();
        return host === reported ? `<span class="vtr-mono">${esc(M.defangIoc(safe))}</span>` : external(safe, label);
    }
    const value = (text, label) => text ? { html: `<span class="tfx-value"><code>${esc(text)}</code>${copyBtn(text, label)}</span>` } : '';
    const described = (label, code, text) => ({ html: `${esc(label)}${text && text !== label ? `<small class="tfx-desc">${esc(text)}</small>` : ''}${code ? `<small class="tfx-desc vtr-mono">${esc(code)}</small>` : ''}` });
    const chips = tags => `<div class="vtr-tags">${tags.map(tag => `<span class="vtr-tag">${esc(tag)}</span>`).join('')}</div>`;

    function samples(record) {
        const items = list(record.malware_samples).filter(s => s && typeof s === 'object');
        if (!items.length) return '';
        const cell = (hash, label) => hash ? `<span class="tfx-value"><code>${esc(hash)}</code>${copyBtn(hash, label)}</span>` : '<span class="vtr-na">Not reported</span>';
        const row = (s, i) => {
            const sha = s.sha256_hash || s.sha256 || '', md5 = s.md5_hash || s.md5 || '', page = s.malware_bazaar || s.malwarebazaar;
            return `<tr><td>${cell(sha, 'SHA-256')}</td><td>${cell(md5, 'MD5')}</td><td>${esc(utc(s.time_stamp || s.timestamp)) || '<span class="vtr-na">Not reported</span>'}</td>
                <td><div class="sgm-row-actions">${external(page, 'MalwareBazaar')}<button type="button" class="sgm-icon-btn" data-tfx="sample" data-id="${esc(record.id)}" data-index="${i}" title="Add sample reference to case" aria-label="Add sample reference to case">${icon('add')}</button></div></td></tr>`;
        };
        const heads = ['SHA-256', 'MD5', 'Linked', 'Reference'], first = items.slice(0, 10), rest = items.slice(10);
        return `<h4>Associated Malware Samples <small>${count(items.length, 'sample')}</small></h4>
            <p class="vtr-note">Samples that ThreatFox links to record ${esc(record.id ?? '')}. MANTIS does not download them.</p>
            ${table(heads, first.map(row).join(''))}${rest.length ? more('More samples', table(heads, rest.map((s, i) => row(s, i + 10)).join('')), String(rest.length)) : ''}`;
    }

    function recordHtml(r, { at, detail, match }) {
        const full = { ...r, ...plain(detail) }, tags = tagsOf(full), known = !has(full.malware_samples);
        return `<div class="vtr tfx-record" data-record="${esc(r.id ?? '')}">
            <h4>IOC and Malware Details</h4>
            ${rows([['Indicator', value(full.ioc, 'indicator')], ['IOC type', full.ioc_type ? described(TYPES[full.ioc_type] || full.ioc_type, full.ioc_type, full.ioc_type_desc) : ''],
                ['Threat classification', full.threat_type ? described(threatOf(full)[0], full.threat_type, full.threat_type_desc) : ''], ['Provider-reported confidence', { html: confidence(confidenceOf(full)) }],
                ['Malware family', familyOf(full) || 'Not reported'], ['Malware identifier', full.malware, true], ['Malware aliases', aliasesOf(full).join(', ')], ['Match', { html: `<span title="${MATCHES[match][1]}">${MATCHES[match][0]}</span>` }]])}
            <h4>Observation History</h4>
            ${rows([['First seen by ThreatFox', utc(full.first_seen) || 'Not reported'], ['Last seen by ThreatFox', full.last_seen ? utc(full.last_seen) : { html: 'Not reported <small>Not a sign of current activity</small>' }], ['Collected by MANTIS', collected(at) || 'Not recorded']])}
            ${samples(full)}
            ${tags.length ? `<h4>Tags</h4>${chips(tags)}` : ''}
            <h4>Source and Provenance</h4>
            ${rows([['ThreatFox ID', full.id, true], ['Reporter', full.reporter], ['Reference', full.reference ? { html: link(full.reference, 'Open reference', full.ioc) } : 'Not reported'],
                ['Malpedia', M.safeUrl(full.malware_malpedia) ? { html: external(full.malware_malpedia, 'Open Malpedia') } : ''], ['Reporter comment', full.comment],
                ['Credits', list(full.credits).map(c => `${c.credits_from}: ${c.credits_amount}`).join(', ')]])}
            <div class="vtr-actions">${has(r.id) ? `<a class="sigma-btn-secondary hd-small" href="https://threatfox.abuse.ch/ioc/${encodeURIComponent(r.id)}/" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} Open in ThreatFox</a>` : ''}
                <button type="button" class="sigma-btn-secondary hd-small" data-tfx="case">${icon('add')} Add Record to Case</button>
                ${has(r.id) && !detail ? `<button type="button" class="sigma-btn-secondary hd-small" data-tfx="detail" title="Requests the comment${known ? ', samples' : ''} and credits of this record">${icon('info')} View Details</button>` : ''}</div>
            <p class="vtr-note is-warn" data-tfx-error role="alert" hidden></p></div>`;
    }

    const unique = items => [...new Set(items.filter(Boolean))];
    function overview(records, indicator, type, partial, limited) {
        const levels = records.map(confidenceOf).filter(v => v !== null), families = unique(records.map(familyOf)), first = records.map(r => r.first_seen).filter(Boolean).sort()[0], last = records.map(r => r.last_seen).filter(Boolean).sort().at(-1);
        const threats = [...new Map(records.map(r => [threatOf(r)[0], threatOf(r)])).values()], types = unique(records.map(r => TYPES[r.ioc_type] || r.ioc_type)), tags = unique(records.flatMap(tagsOf));
        const short = (items, n = 3) => items.slice(0, n).join(', ') + (items.length > n ? ` and ${items.length - n} more` : '');
        const single = records.length === 1 ? records[0] : null, missing = records.length - levels.length;
        return `<div class="vtr-head"><div><strong class="vtr-name">${esc(short(families) || 'No malware family reported')}</strong><span class="vtr-mono">${esc(single && type !== 'keyword' ? single.ioc : indicator)}</span></div>
                <div class="vtr-tags">${threats.map(([label, tone]) => M.badge(tone, label)).join('')}</div></div>
            ${rows([['Provider-reported confidence', { html: confidence(levels.length ? Math.min(...levels) : null, levels.length ? Math.max(...levels) : null) + (levels.length && missing ? ` <small>${missing} without a value</small>` : '') }],
                [type === 'keyword' ? 'Records' : 'Matching records', `${records.length.toLocaleString()}${limited ? ' (request limit, more may exist)' : ''}${partial ? `, plus ${partial} text matches` : ''}`], ['IOC type', short(types)],
                [single ? 'Malware identifier' : 'Malware identifiers', short(unique(records.map(r => r.malware))), true], [single ? 'First seen' : 'Earliest first seen', utc(first) || 'Not reported'], [single ? 'Last seen' : 'Latest last seen', utc(last) || 'Not reported']])}
            ${tags.length ? chips(tags.slice(0, 12)) + (tags.length > 12 ? more('More tags', chips(tags.slice(12)), String(tags.length - 12)) : '') : ''}
            <p class="vtr-note">Reported by ThreatFox and not verified by MANTIS. The API leaves out records older than six months, so these dates describe past observations, and a missing record does not mean that an indicator is benign.</p>`;
    }

    /** Cards of a ThreatFox response, or an empty list when it has no records. */
    function sections(data, { indicator, type, at }) {
        const all = recordsOf(data);
        if (!all.length) return [];
        const typed = all.map(r => ({ r, match: matchOf(r, indicator, type) })), rank = Object.keys(MATCHES);
        const own = typed.filter(x => x.match !== 'partial').sort((a, b) => rank.indexOf(a.match) - rank.indexOf(b.match)), partial = typed.filter(x => x.match === 'partial');
        const one = x => recordHtml(x.r, { at, match: x.match, detail: data.details?.[x.r.id] });
        const fold = (x, open = false) => {
            const level = confidenceOf(x.r), facts = [threatOf(x.r)[0], level === null ? 'confidence not reported' : `confidence ${level}%`, utc(x.r.first_seen), MATCHES[x.match][0]];
            return `<details class="vtr-more tfx-fold"${open ? ' open' : ''}><summary><strong class="vtr-mono">${esc(x.r.ioc || 'No value')}</strong> <span>${esc([familyOf(x.r), ...facts].filter(Boolean).join(', '))}</span></summary><div>${one(x)}</div></details>`;
        };
        const folds = items => items.slice(0, 25).map(x => fold(x)).join('') + (items.length > 25 ? more('More records', items.slice(25).map(x => fold(x)).join(''), String(items.length - 25)) : '');
        const cards = [];
        const part = (title, symbol, html) => cards.push({ title, icon: symbol, html: `<div class="vtr vt-details-grid tfx">${html}</div>` });
        if (own.length) part('Intelligence Overview', 'description', overview(own.map(x => x.r), indicator, type, partial.length, data.limit > 0 && all.length >= data.limit));
        if (data.partial_error) part('Incomplete Search', 'warning', `<p class="vtr-note is-warn">One of two ThreatFox searches failed: ${esc(data.partial_error)}. More records may exist.</p>`);
        if (own.length) part(own.length === 1 ? 'Record Details' : 'Records', 'list_alt', own.length === 1 ? one(own[0]) : folds(own));
        if (partial.length) part('Text Matches', 'search', `<p class="vtr-note">These indicators only contain the searched text. They are different indicators and are not counted as matches${own.length ? '' : '. ThreatFox returned no record of the searched indicator, which does not mean that it is benign'}.</p>${more('Show records', folds(partial), String(partial.length))}`);
        return cards;
    }

    // ---- Actions ----
    const runOf = node => window.IocSearch.runFor(node.closest('.result-block'));
    const findRecord = (node, run) => {
        const id = node.closest('[data-record]').dataset.record, data = run.results.threatfox;
        const found = recordsOf(data).find(r => String(r.id ?? '') === id);
        return { ...found, ...plain(data.details?.[id]) };
    };
    const atOf = run => run.sources.get('threatfox')?.at;
    const snapshot = pairs => Object.fromEntries(pairs.filter(([, v]) => has(v) && v !== '').map(([k, v]) => [k, String(v).slice(0, 1000)]));
    const recordUrl = r => has(r.id) ? `https://threatfox.abuse.ch/ioc/${encodeURIComponent(r.id)}/` : '';
    const provenance = r => [['ThreatFox ID', r.id], ['Indicator', r.ioc], ['Threat classification', r.threat_type], ['Malware family', familyOf(r)], ['Malware identifier', r.malware], ['Provider-reported confidence', confidenceOf(r) === null ? '' : `${confidenceOf(r)}%`],
        ['First seen', r.first_seen], ['Last seen', r.last_seen], ['Reporter', r.reporter], ['Reference', r.reference], ['Malpedia', r.malware_malpedia], ['Tags', tagsOf(r).join(', ')]];
    const NOTICE = 'A new indicator starts with the assessment Unknown. An existing one is linked and keeps its assessment.';
    function addToCase(run, record, sample) {
        const T = window.CaseTools, sha = sample && (sample.sha256_hash || sample.sha256 || sample.md5_hash), at = atOf(run);
        // The registry keeps the address. The port stays in the evidence record.
        const canonical = sample ? sha : record.ioc_type === 'ip:port' ? String(record.ioc).replace(/:\d+$/, '').replace(/^\[|\]$/g, '') : record.ioc;
        T.addToCase({ open: 'indicators', items: [T.iocItem(canonical, NOTICE), T.evidenceItem({ kind: 'intelligence', title: sample ? `ThreatFox sample association: ${sha}` : `ThreatFox: ${record.ioc}`, source: 'ThreatFox',
            record_id: `threatfox:${record.id}${sample ? `:${sha}` : ''}`, url: recordUrl(record), published_at: '', collected_at: at ? new Date(at).toISOString() : undefined,
            snapshot: snapshot([...(sample ? [['SHA-256', sample.sha256_hash || sample.sha256], ['MD5', sample.md5_hash || sample.md5], ['Linked', sample.time_stamp], ['MalwareBazaar', sample.malware_bazaar]] : []), ...provenance(record)]) })] });
    }
    async function loadDetail(button) {
        const box = button.closest('[data-record]'), run = runOf(button), id = box.dataset.record, data = run.results.threatfox, note = box.querySelector('[data-tfx-error]');
        button.disabled = true;
        button.innerHTML = `${icon('progress_activity', 'ms-spin')} Loading Details`;
        try {
            const response = await fetch('/api/threatfox-ioc-detail', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ioc_id: id, abusech_key: document.getElementById('abusech-key')?.value.trim() || localStorage.getItem('ioc_abusech_key') || '' }) });
            const answer = await response.json().catch(() => ({}));
            if (!response.ok || answer.error) throw new Error(typeof answer.error === 'string' ? answer.error : `HTTP ${response.status}`);
            const detail = recordsOf(answer).find(r => String(r.id) === id);
            if (!detail) throw new Error('ThreatFox has no details of this record. It may have expired');
            (data.details ||= {})[id] = detail;
            if (run.historyId) window.saveHistory(run.type, run.indicator, run.results).catch(e => console.error('History save error:', e));
            const r = recordsOf(data).find(x => String(x.id ?? '') === id);
            box.outerHTML = recordHtml(r, { at: atOf(run), match: matchOf(r, run.indicator, run.type), detail });
        } catch (error) {
            note.textContent = `The details could not be loaded: ${error.message}.`;
            note.hidden = false;
            button.disabled = false;
            button.innerHTML = `${icon('refresh')} Try Again`;
        }
    }
    document.addEventListener('click', event => {
        const button = event.target.closest?.('[data-tfx]');
        if (!button) return;
        if (button.dataset.tfx === 'detail') return loadDetail(button);
        const run = runOf(button), record = findRecord(button, run);
        addToCase(run, record, button.dataset.tfx === 'sample' ? list(record.malware_samples).filter(s => s && typeof s === 'object')[button.dataset.index] : null);
    });

    window.IocThreatFox = { sections, recordsOf, matchOf, utc, confidenceOf, aliasesOf };
})();

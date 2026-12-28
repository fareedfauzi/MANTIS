// Sample Downloader: checks hashes in a chosen repository and saves samples as protected archives or separate files.
(() => {
    const HASH_RE = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i;
    const MAX_HASHES = 50;
    const { escapeHtml: esc, icon, badge, copyText, formatBytes, formatDate, showProgress, openModal, menuHtml, safeUrl } = window.MantisUtils;
    const hashType = hash => ({ 32: 'MD5', 40: 'SHA-1', 64: 'SHA-256' }[hash.length] || 'Unknown');
    const byId = suffix => document.getElementById(`samples-downloader-${suffix}`);
    const plural = (n, word, many = `${word}s`) => `${n} ${n === 1 ? word : many}`;
    const PROVIDERS = {
        virustotal: {
            name: 'VirusTotal', docs: 'API documentation', stored: 'ioc_vt_key', keyName: 'API key', needs: 'Downloads need a Premium plan',
            about: 'Any VirusTotal key can check hashes; free keys allow about 4 checks a minute. Downloads need a VirusTotal Premium plan.',
            terms: 'https://docs.virustotal.com/reference/files-download', portal: 'https://www.virustotal.com/gui/my-apikey',
            direct: 'Unprotected malware, saved as <code class="hd-mono">&lt;hash&gt;.bin</code>. Use only in an isolated environment.',
            denied: 'VirusTotal accepted the key but does not allow it to download samples. You can check the same hashes on MalwareBazaar.',
        },
        malwarebazaar: {
            name: 'MalwareBazaar', docs: 'Terms of use', stored: 'ioc_abusech_key', keyName: 'Auth-Key', needs: 'Free abuse.ch account',
            about: 'Checks and downloads need the free abuse.ch Auth-Key. The limit is 2,000 downloads a day for each IP address. Commercial use may need a paid subscription.',
            terms: 'https://abuse.ch/terms-of-use/', portal: 'https://auth.abuse.ch/',
            direct: 'One protected ZIP archive for each sample, as MalwareBazaar delivers it. Password: <code class="hd-mono">infected</code>',
            denied: 'MalwareBazaar does not allow this account to use the service. Check your account at abuse.ch.',
        },
        malshare: {
            name: 'MalShare', stored: 'ioc_malshare_key', keyName: 'API key', checksOnly: true, quota: true, docs: 'API documentation',
            about: 'MANTIS checks on MalShare if a file is stored there. Downloads are not offered here. A standard key allows 2,000 requests a day. Commercial use must be reported to MalShare.',
            terms: 'https://malshare.com/doc.php', portal: 'https://malshare.com/register.php',
            direct: 'MalShare is used for checks only.',
            denied: 'MalShare does not allow this request with your key. Check your MalShare account.',
        },
    };
    const savedKey = id => (localStorage.getItem(PROVIDERS[id].stored) || '').trim();

    let directoryHandle = null;
    let bound = false;
    let running = false;
    let provider = 'virustotal';
    const records = new Map(); // one row for each provider and hash
    const aliases = new Map(); // another hash of a sample that already has a row
    // What the provider last said about the saved key: unknown, accepted (checks work), verified (a download worked), denied or rejected.
    const access = Object.fromEntries(Object.keys(PROVIDERS).map(id => [id, { key: null, state: 'unknown' }]));
    let serverKeys = {}; // repositories with a key on the server; empty until the server answered
    let serverKnown = false;
    const limits = {}; // when a repository last refused a request because of its limit
    const quotas = {}; // the quota that a repository stated
    /** The key of this browser, of the account or of the server. The server chooses in the same order. */
    const keyOf = id => window.MantisApiKeysUI.keyState(PROVIDERS[id].stored.slice(4, -4), { server: Boolean(serverKeys[id]) });
    const hasKey = id => keyOf(id).usable || !serverKnown;
    const clock = time => `${new Date(time).toISOString().slice(11, 16)} UTC`;
    const rowKey = (id, hash) => `${id}:${hash}`;
    const rowOf = (id, hash) => records.get(aliases.get(rowKey(id, hash)) || rowKey(id, hash));

    const parseHashes = () => {
        const unique = [...new Set(byId('hashes').value.split(/[\s,;]+/).map(v => v.trim().toLowerCase()).filter(Boolean))];
        const valid = unique.filter(v => HASH_RE.test(v));
        return { valid, invalid: unique.filter(v => !HASH_RE.test(v)), overLimit: valid.length > MAX_HASHES };
    };
    const mode = () => document.querySelector('input[name="samples-output-mode"]:checked')?.value || 'zip';
    const plainKeyText = id => `Add your ${PROVIDERS[id].name} ${PROVIDERS[id].keyName} in Settings.`;
    /** Why a check cannot start. Folder and safe handling do not matter for a check. */
    const checkReasons = id => {
        const { valid, invalid, overLimit } = parseHashes();
        return [running && 'A request is already in progress.', !valid.length && !invalid.length && 'Enter at least one valid hash.',
            invalid.length && (valid.length ? 'Some entered hashes are invalid.' : 'The entered hashes are invalid.'), overLimit && `Enter no more than ${MAX_HASHES} hashes.`, !hasKey(id) && plainKeyText(id)].filter(Boolean);
    };
    /** What a download needs besides hashes. */
    const handlingReasons = () => [Boolean(window.showDirectoryPicker) && !directoryHandle && 'Choose a folder.', !byId('consent').checked && 'Confirm the safe handling of samples.'].filter(Boolean);
    const startReasons = id => PROVIDERS[id].checksOnly ? [`Downloads are not offered for ${PROVIDERS[id].name}. Select another repository to download.`] : running ? checkReasons(id) : [...checkReasons(id), ...handlingReasons()];
    /** Refusals that do not disable a button, because the account or the limit can have changed since. */
    const warnings = id => [access[id].state === 'denied' && !PROVIDERS[id].checksOnly && `${PROVIDERS[id].name} refused downloads with this ${PROVIDERS[id].keyName}. Your plan may not include them.`,
        access[id].state === 'rejected' && `${PROVIDERS[id].name} rejected the ${PROVIDERS[id].keyName}.`,
        limits[id] && `${PROVIDERS[id].name} reported at ${clock(limits[id])} that its request limit was reached.`].filter(Boolean);

    const updateForm = () => {
        const { valid, invalid, overLimit } = parseHashes();
        const summary = byId('input-summary');
        const problems = [];
        if (invalid.length) problems.push(`${plural(invalid.length, 'invalid entry', 'invalid entries')}: ${invalid[0].slice(0, 24)}${invalid[0].length > 24 ? '…' : ''}`);
        if (overLimit) problems.push(`${valid.length} hashes entered. The limit is ${MAX_HASHES}.`);
        summary.textContent = problems.join(' ') || (valid.length ? plural(valid.length, 'valid hash', 'valid hashes') : '');
        summary.classList.toggle('vtd-problem', problems.length > 0);
        const check = checkReasons(provider), start = startReasons(provider);
        byId('check').disabled = check.length > 0;
        byId('start').disabled = start.length > 0;
        ['clear', 'folder', 'consent'].forEach(id => { byId(id).disabled = running; });
        document.querySelectorAll('input[name="samples-provider"], input[name="samples-output-mode"]').forEach(input => { input.disabled = running; });
        const same = check.length && check.join() === start.join(), line = (label, text, symbol) => text.length ? `<li>${icon(symbol)}<span>${label ? `<strong>${label}:</strong> ` : ''}${esc(text.join(' '))}</span></li>` : '';
        const html = (same ? line('Check Availability and Start Download', check, 'info') : line('Check Availability', check, 'info') + line('Start Download', start, 'info')) + (running ? '' : line('', warnings(provider), 'warning'));
        if (byId('needs').innerHTML !== html) byId('needs').innerHTML = html;
        updateGuide();
        if (!records.size) renderEmpty();
    };

    // ---- Getting Started ----
    const STEP = { done: ['check_circle', 'Completed'], todo: ['schedule', 'Pending'], blocked: ['error', 'Blocked'], unneeded: ['remove_circle', 'Not needed'] };
    /** Each step describes the current state of the form and what the repository really answered. */
    const steps = () => {
        const p = PROVIDERS[provider], { valid, invalid, overLimit } = parseHashes(), state = access[provider].state, folder = !window.showDirectoryPicker || directoryHandle;
        const checked = valid.filter(hash => ['yes', 'listed', 'no'].includes(rowOf(provider, hash)?.available)), found = checked.filter(hash => rowOf(provider, hash).available !== 'no').length;
        const verify = () => {
            if (!hasKey(provider)) return ['blocked', `No ${p.keyName} is saved for ${p.name}.`];
            if (state === 'rejected') return ['blocked', `${p.name} rejected the ${p.keyName}.`];
            if (state === 'denied') return ['blocked', p.denied];
            if (limits[provider]) return ['blocked', `The ${p.name} request limit was reached at ${clock(limits[provider])}. Try again later.`];
            const downloads = provider === 'virustotal' && state === 'accepted' ? ' Only a download shows if your plan includes downloads.' : '';
            if (valid.length && checked.length === valid.length) return ['done', `${plural(found, 'record')} found for ${plural(valid.length, 'hash', 'hashes')}.${downloads}`];
            if (state === 'accepted' || state === 'verified') return ['todo', `${p.name} accepted the ${p.keyName}. ${checked.length} of ${plural(valid.length, 'hash', 'hashes')} checked.${downloads}`];
            return ['todo', `${keyOf(provider).usable && keyOf(provider).source !== 'server' ? `The ${p.keyName} is saved but not verified.` : `The ${p.keyName} is not verified.`} Check Availability tests it.`];
        };
        return [['Select a repository', 'done', `${p.name}${p.checksOnly ? ', for availability checks' : ''}`],
            ['Enter valid sample hashes', invalid.length || overLimit ? 'blocked' : valid.length ? 'done' : 'todo', invalid.length ? `${plural(invalid.length, 'entry is', 'entries are')} not a valid hash.` : overLimit ? `${valid.length} hashes entered. The limit is ${MAX_HASHES}.` : valid.length ? plural(valid.length, 'valid hash', 'valid hashes') : 'MD5, SHA-1 or SHA-256'],
            ['Verify availability and repository access', ...verify()],
            ['Review safe handling and destination', ...(p.checksOnly ? ['unneeded', 'A check saves no files.'] : [folder ? 'done' : 'todo', `${mode() === 'zip' || provider === 'malwarebazaar' ? 'Samples stay in protected archives.' : 'Samples are saved unprotected.'} ${directoryHandle ? `Folder: ${directoryHandle.name}` : folder ? 'The browser saves to its downloads folder.' : 'Choose a folder.'}`])],
            ['Confirm analyst authorization', ...(p.checksOnly ? ['unneeded', 'Needed only for downloads.'] : byId('consent').checked ? ['done', 'Confirmed for this session.'] : ['todo', 'Needed only for downloads.'])]];
    };
    const updateGuide = () => {
        const all = steps(), needed = all.filter(([, state]) => state !== 'unneeded');
        byId('guide-count').textContent = `${needed.filter(([, state]) => state === 'done').length} of ${needed.length} completed`;
        const html = all.map(([title, state, text]) => `<li data-state="${state}">${icon(STEP[state][0])}<div><strong>${title}</strong><span class="sr-only">${STEP[state][1]}.</span><small>${esc(text)}</small></div></li>`).join('');
        if (byId('guide-steps').innerHTML !== html) byId('guide-steps').innerHTML = html;
    };

    const accessLabel = id => {
        const p = PROVIDERS[id], key = savedKey(id);
        if (access[id].key !== key) access[id] = { key, state: 'unknown' };
        return {
            verified: ['valid', 'Download access confirmed'],
            accepted: ['status', p.checksOnly ? 'API key accepted for checks' : id === 'virustotal' ? 'Key accepted, downloads not confirmed' : 'Auth-Key accepted'],
            denied: ['critical', 'No download access'],
            rejected: ['critical', `${p.keyName} rejected`],
            unknown: key ? ['neutral', `${p.keyName} saved, not verified`] : { account: ['neutral', `${p.keyName} in your account, not verified`], server: ['neutral', `${p.keyName} on the server, not verified`] }[keyOf(id).source]
                || ['medium', keyOf(id).status === 'unreadable_key' ? `Saved ${p.keyName} unreadable` : `No ${p.keyName} saved`],
        }[access[id].state];
    };
    const updateAccess = () => {
        const p = PROVIDERS[provider];
        Object.keys(PROVIDERS).forEach(id => { byId(`status-${id}`).innerHTML = badge(...accessLabel(id)); });
        const state = access[provider].state, key = savedKey(provider), notice = byId('access');
        const message = state === 'denied' ? p.denied : state === 'rejected' ? `${p.name} rejected the ${p.keyName}. Check it in Settings.` : !hasKey(provider) ? keyOf(provider).status === 'unreadable_key' ? keyOf(provider).text : plainKeyText(provider) : '';
        notice.hidden = !message;
        notice.innerHTML = message ? `<div>${esc(message)}</div>${state === 'denied' ? '' : '<button type="button" class="tgm-more" data-open-settings>Open Settings</button>'}${keyOf(provider).source ? '' : `<a class="tgm-link" href="${p.portal}" target="_blank" rel="noopener noreferrer">Get the ${p.keyName} ${icon('open_in_new')}</a>`}` : '';
        byId('about').innerHTML = `${esc(p.about)} <a class="tgm-link" href="${p.terms}" target="_blank" rel="noopener noreferrer">${p.docs} ${icon('open_in_new')}</a>`;
        const quota = quotas[provider];
        byId('quota').hidden = !p.quota;
        byId('quota').innerHTML = p.quota ? `<button type="button" class="sigma-btn-secondary hd-small" data-quota${hasKey(provider) ? '' : ' disabled'}>${icon('speed')} Check Quota</button><span role="status">${esc(quota?.error || (quota ? `${p.name} stated at ${clock(quota.collected_at)}: ${[quota.remaining !== null && `${quota.remaining.toLocaleString()} requests left`, quota.limit !== null && `${quota.limit.toLocaleString()} allowed a day`].filter(Boolean).join(', ')}.` : hasKey(provider) ? `Asks ${p.name} for the limit of your key.` : `Needs a saved ${p.keyName}.`))}</span>` : '';
        byId('disclosure').textContent = `Every hash that you check or download is disclosed to ${p.name}. No files are uploaded.`;
        byId('direct-text').innerHTML = p.direct;
        byId('folder-hint').textContent = provider === 'virustotal' ? 'Antivirus software may remove unprotected samples from this folder.' : p.checksOnly ? 'A check saves no files.' : 'Every sample stays in a protected archive. MANTIS does not unpack it.';
    };
    const noteAccess = (id, status, downloading) => {
        if (status === 401 && !keyOf(id).source) return; // nothing was rejected
        if (status === 429) limits[id] = Date.now();
        else if ([200, 404].includes(status)) delete limits[id];
        const state = status === 401 ? 'rejected' : status === 403 && (downloading || PROVIDERS[id].checksOnly) ? 'denied' : status === 200 && downloading ? 'verified'
            : [200, 404].includes(status) && access[id].state !== 'verified' && !(downloading === false && access[id].state === 'denied' && !PROVIDERS[id].checksOnly) ? 'accepted' : '';
        if (state) access[id] = { key: savedKey(id), state };
        updateAccess();
    };
    const chooseProvider = id => {
        provider = id;
        localStorage.setItem('mantis_sample_provider', id);
        document.querySelectorAll('input[name="samples-provider"]').forEach(input => { input.checked = input.value === id; });
        updateAccess();
        updateForm();
    };

    // ---- Results ----
    const STATUS = {
        queued: ['status', 'Waiting'], checking: ['status', 'Checking'], downloading: ['status', 'Downloading'], fetched: ['status', 'Added to archive'],
        checked: ['valid', 'Record found'], saved: ['valid', 'Downloaded'], missing: ['neutral', 'Record not found'], nokey: ['medium', 'Missing credentials'], key: ['critical', 'Key rejected'], denied: ['critical', 'Insufficient permissions'],
        invalid: ['medium', 'Invalid input'], limit: ['medium', 'Rate limit reached'], provider: ['critical', 'Provider error'], connection: ['critical', 'Connection error'], mismatch: ['critical', 'Hash mismatch'], storage: ['critical', 'Storage failure'], skipped: ['neutral', 'Not requested'], failed: ['critical', 'Failed'],
    };
    const FAILED = ['missing', 'nokey', 'key', 'denied', 'invalid', 'limit', 'provider', 'connection', 'mismatch', 'storage', 'failed', 'skipped'];
    const AVAILABLE = { yes: ['valid', 'Available'], listed: ['status', 'Listed'], no: ['neutral', 'Not available'], unknown: ['neutral', 'Not checked'] };
    const failure = (id, status, message = '') => {
        const p = PROVIDERS[id];
        if (status === 404) return ['missing', message || `${p.name} does not have this sample.`];
        if (status === 400) return ['invalid', message || `${p.name} did not accept this hash.`];
        if (status === 401) return keyOf(id).source ? ['key', `${p.name} rejected the ${p.keyName}.`] : ['nokey', `No ${p.name} ${p.keyName} is saved. Add it in Settings.`];
        if (status === 403) return ['denied', message || `Your ${p.name} account has no download access.`];
        if (status === 429) return ['limit', `The ${p.name} request limit is reached. Try again later.`];
        if (status === 413) return ['failed', 'The batch is larger than the 1 GB limit.'];
        if (status === 422) return ['mismatch', 'The downloaded bytes did not match the requested hash. Nothing was saved for this hash.'];
        if (status === 507) return ['storage', 'Temporary storage failed. Nothing was saved for this hash.'];
        if (status === 502 && !/reached|interrupted/.test(message)) return ['provider', message || `${p.name} answered with an error.`];
        if ([0, 502, 504].includes(status)) return ['connection', message || `${p.name} could not be reached.`];
        return ['failed', message || `${p.name} could not deliver the sample (HTTP ${status}).`];
    };
    const actionsOf = row => {
        const off = running ? ' disabled' : '', others = Object.keys(PROVIDERS).filter(id => id !== row.provider && !rowOf(id, row.hash)), p = PROVIDERS[row.provider];
        const button = (act, text, id = row.provider, cls = 'sigma-btn-secondary hd-small') => `<button type="button" class="${cls}" data-act="${act}" data-provider="${id}" data-hash="${esc(row.hash)}"${off}>${text}</button>`;
        const askOther = (id, cls) => button('check', `Check ${PROVIDERS[id].name}`, id, cls), first = row.available === 'no' ? others[0] : '';
        const main = first ? askOther(first) : row.available === 'no' ? '' : row.info && row.status !== 'saved' && !p.checksOnly ? button('download', 'Download') : row.info ? '' : button('check', 'Check');
        const items = [row.info && button('details', 'Details', row.provider, ''), ...others.filter(id => id !== first).map(id => askOther(id, '')),
            safeUrl(row.info?.url) && `<a href="${esc(row.info.url)}" target="_blank" rel="noopener noreferrer">Open on ${PROVIDERS[row.provider].name}</a>`,
            `<button type="button" data-copy-hash="${esc(row.hash)}">Copy hash</button>`].filter(Boolean).join('');
        return `<div class="sgm-row-actions">${main}${menuHtml(items)}</div>`;
    };
    const renderResults = () => {
        const rows = [...records.values()], count = test => rows.filter(test).length;
        const saved = count(row => row.status === 'saved'), failed = count(row => FAILED.includes(row.status));
        byId('tools').hidden = !rows.length;
        byId('counts').textContent = `${saved} downloaded, ${count(row => ['yes', 'listed'].includes(row.available))} found, ${count(row => row.available === 'no')} not available`;
        byId('copy-success').disabled = !saved;
        byId('copy-failed').disabled = !failed;
        byId('results').innerHTML = rows.length ? `<div class="hd-table-wrap"><table class="hd-table sd-table"><colgroup><col><col style="width:135px"><col style="width:150px"><col style="width:130px"><col style="width:120px"><col style="width:230px"><col style="width:200px"></colgroup>
            <thead><tr><th>Requested hash</th><th>Provider</th><th>Malware family</th><th>File type</th><th>Availability</th><th>Status</th><th>Actions</th></tr></thead><tbody>${rows.map(row => `<tr>
            <td><code class="hd-mono sd-hash" title="${esc(row.hash)}">${esc(row.hash)}</code><small class="hd-muted">${hashType(row.hash)}${row.also?.length ? `, also entered as ${row.also.map(hashType).join(' and ')}` : ''}</small></td>
            <td>${PROVIDERS[row.provider].name}${row.at ? `<small class="hd-muted">Checked ${esc(formatDate(row.at))}</small>` : ''}</td><td>${row.info?.family ? esc(row.info.family) : `<span class="hd-muted">${row.info ? 'Not named' : '–'}</span>`}</td><td>${esc(row.info?.file_type || '') || '<span class="hd-muted">–</span>'}</td>
            <td>${badge(...AVAILABLE[row.available || 'unknown'])}</td><td>${badge(...STATUS[row.status])}${row.detail ? `<small class="hd-muted sd-detail">${esc(row.detail)}</small>` : ''}</td><td>${actionsOf(row)}</td></tr>`).join('')}</tbody></table></div>`
            : '';
        if (!rows.length) renderEmpty();
        updateGuide();
    };
    const renderEmpty = () => {
        const { valid, invalid } = parseHashes();
        const [symbol, title, text] = !valid.length && !invalid.length ? ['search', 'No hashes entered', 'Enter sample hashes above to look them up in a repository.']
            : !valid.length ? ['error', 'Invalid input', 'None of the entries is an MD5, SHA-1 or SHA-256 hash.']
            : !hasKey(provider) ? ['key', 'Missing credentials', plainKeyText(provider)]
            : ['schedule', 'Availability not checked', `Check Availability asks ${PROVIDERS[provider].name} for ${plural(valid.length, 'hash', 'hashes')}.`];
        byId('results').innerHTML = `<div class="sd-empty">${icon(symbol)}<div><strong>${title}</strong><small>${esc(text)}</small></div></div>`;
    };
    const setRow = (id, hash, changes) => {
        const key = aliases.get(rowKey(id, hash)) || rowKey(id, hash), old = records.get(key) || { hash, provider: id, status: 'queued', detail: '' };
        const next = { ...old, ...changes };
        if (records.has(key) && Object.keys(changes).every(k => old[k] === next[k])) return;
        records.set(key, next);
        renderResults();
    };
    const setFailure = (id, hash, status, message) => {
        const [state, detail] = failure(id, status, message);
        setRow(id, hash, { status: state, detail, at: new Date().toISOString(), ...(status === 404 ? { available: 'no' } : {}) });
    };
    /** Rows stay while their hash is still entered, so that both providers can be compared. */
    const keepEntered = () => {
        const entered = new Set(parseHashes().valid);
        for (const [key, row] of records) if (!entered.has(row.hash) && !(row.also || []).some(h => entered.has(h))) records.delete(key);
        for (const [key, target] of aliases) if (!records.has(target)) aliases.delete(key);
    };
    const progress = options => showProgress(byId('progress'), options);

    const responseError = async response => {
        const detail = (await response.json().catch(() => ({}))).detail;
        const error = new Error(typeof detail === 'string' ? detail : detail?.message || '');
        error.status = response.status;
        error.failed = Array.isArray(detail?.failed) ? detail.failed : [];
        return error;
    };
    const post = async (path, body) => {
        try {
            return await fetch(`${API_BASE}/api/samples/${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        } catch {
            throw Object.assign(new Error('MANTIS could not be reached.'), { status: 0, failed: [] });
        }
    };

    // ---- Checks ----
    const checkOne = async (id, hash) => {
        setRow(id, hash, { status: 'checking', detail: '' });
        const response = await post('lookup', { provider: id, file_hash: hash, api_key: savedKey(id) });
        noteAccess(id, response.status, false);
        if (!response.ok) throw await responseError(response);
        const info = await response.json();
        const first = [...records.values()].find(row => row.provider === id && row.hash !== hash && row.info?.sha256 && row.info.sha256 === info.sha256);
        if (first) { // the same sample was entered with another hash
            records.delete(rowKey(id, hash));
            aliases.set(rowKey(id, hash), rowKey(id, first.hash));
            first.also = [...new Set([...(first.also || []), hash])];
            return renderResults();
        }
        const stored = info.downloadable !== false;
        setRow(id, hash, { info, at: info.collected_at || new Date().toISOString(), available: !stored ? 'no' : info.downloadable ? 'yes' : 'listed', status: 'checked', detail: !stored ? `${PROVIDERS[id].name} knows the hash but does not store the file.` : info.downloadable ? '' : PROVIDERS[id].checksOnly ? 'MalShare stores the file. Its files are not all malicious.' : 'The file is known. The download shows if your plan allows it.' });
    };
    const runChecks = async (id, hashes) => {
        const todo = hashes.filter(hash => !rowOf(id, hash)?.info && rowOf(id, hash)?.available !== 'no');
        if (!todo.length) return showNotification(`These hashes were already checked on ${PROVIDERS[id].name}. Use Reset to start again.`);
        const reasons = checkReasons(id).filter(text => text === plainKeyText(id));
        if (reasons.length) return showNotification(reasons[0]);
        begin();
        const before = new Map(todo.map(hash => [hash, rowOf(id, hash)]));
        todo.forEach(hash => setRow(id, hash, { status: 'queued', detail: '' }));
        let cursor = 0, done = 0, stop = null;
        const show = () => progress({ percent: done / todo.length * 100, label: `Checking ${PROVIDERS[id].name}`, meta: `${done} of ${todo.length} checked` });
        show();
        await Promise.all(Array.from({ length: id === 'malwarebazaar' ? 2 : 1 }, async () => {
            while (cursor < todo.length) {
                const hash = todo[cursor++];
                if (stop) setRow(id, hash, { status: 'skipped', detail: stop });
                else {
                    try {
                        await checkOne(id, hash);
                        const old = before.get(hash);
                        if (old?.status === 'saved') setRow(id, hash, { status: 'saved', available: 'yes', detail: old.detail });
                    } catch (error) {
                        setFailure(id, hash, error.status, error.message);
                        if ([401, 403, 429].includes(error.status)) stop = failure(id, error.status, error.message)[1];
                    }
                }
                done += 1;
                show();
            }
        }));
        const found = todo.filter(hash => ['yes', 'listed'].includes(rowOf(id, hash)?.available)).length;
        finish({ state: stop ? 'failed' : 'completed', percent: stop ? null : 100, label: stop ? 'Check stopped' : 'Check completed', detail: stop || '', meta: `${found} of ${todo.length} found on ${PROVIDERS[id].name}` });
    };
    const begin = () => { running = true; keepEntered(); updateForm(); renderResults(); };
    const finish = options => { running = false; progress(options); updateForm(); renderResults(); };

    // ---- Downloads ----
    // Reads a response while reporting the received share, or null when the size is unknown.
    const readBlob = async (response, onShare) => {
        const total = Number(response.headers.get('Content-Length') || 0);
        if (!response.body) return response.blob();
        const reader = response.body.getReader();
        const chunks = [];
        let received = 0;
        for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            chunks.push(value);
            received += value.length;
            onShare(total ? Math.min(1, received / total) : null, received);
        }
        return new Blob(chunks, { type: 'application/octet-stream' });
    };

    const saveBlob = async (filename, blob) => {
        if (!directoryHandle) {
            // Firefox, Safari and plain-HTTP pages cannot choose a folder.
            const url = URL.createObjectURL(blob);
            const link = Object.assign(document.createElement('a'), { href: url, download: filename });
            document.body.appendChild(link);
            link.click();
            link.remove();
            setTimeout(() => URL.revokeObjectURL(url), 10000);
            return;
        }
        if (directoryHandle.queryPermission) {
            let permission = await directoryHandle.queryPermission({ mode: 'readwrite' });
            if (permission !== 'granted') permission = await directoryHandle.requestPermission({ mode: 'readwrite' });
            if (permission !== 'granted') throw new Error('Write access to the selected folder was denied.');
        }
        const writable = await (await directoryHandle.getFileHandle(filename, { create: true })).createWritable();
        try {
            await writable.write(blob);
            await writable.close();
        } catch (error) {
            await writable.abort().catch(() => {});
            throw error;
        }
    };

    const downloadDirect = async (id, hashes) => {
        let cursor = 0, finished = 0, stop = '';
        const shares = new Map(), ending = id === 'malwarebazaar' ? 'zip' : 'bin';
        const show = () => progress({
            percent: (finished + [...shares.values()].reduce((sum, v) => sum + v, 0)) / hashes.length * 100,
            label: `Downloading from ${PROVIDERS[id].name}`, meta: `${finished} of ${hashes.length} finished`,
        });
        show();
        await Promise.all(Array.from({ length: Math.min(2, hashes.length) }, async () => {
            while (cursor < hashes.length) {
                const hash = hashes[cursor++];
                if (stop) {
                    setRow(id, hash, { status: 'skipped', detail: stop });
                } else {
                    setRow(id, hash, { status: 'downloading', detail: '' });
                    try {
                        const response = await post('download', { provider: id, file_hash: hash, api_key: savedKey(id) });
                        noteAccess(id, response.status, true);
                        if (!response.ok) throw await responseError(response);
                        const blob = await readBlob(response, share => { shares.set(hash, share || 0); show(); });
                        await saveBlob(`${hash}.${ending}`, blob);
                        const integrity = id === 'malwarebazaar' ? 'Protected member verified' : 'Hash verified';
                        setRow(id, hash, { status: 'saved', available: 'yes', detail: `${formatBytes(blob.size)} saved as ${ending.toUpperCase()} · ${integrity}` });
                    } catch (error) {
                        if (error.status === undefined) setRow(id, hash, { status: 'failed', detail: error.message || 'The sample could not be saved.' });
                        else setFailure(id, hash, error.status, error.message);
                        if ([401, 403, 429].includes(error.status)) stop = failure(id, error.status, error.message)[1];
                    }
                }
                shares.delete(hash);
                finished += 1;
                show();
            }
        }));
        return stop;
    };

    const archiveName = (response, id) => (response.headers.get('Content-Disposition') || '').match(/filename="?([^";]+)"?/i)?.[1]
        || `${id}_samples_${new Date().toISOString().replace(/[-:]|\..+/g, '').replace('T', '_')}.zip`;

    const downloadZip = async (id, hashes) => {
        const requestId = [...crypto.getRandomValues(new Uint8Array(12))].map(b => b.toString(16).padStart(2, '0')).join('');
        const applyResults = results => Object.entries(results || {}).forEach(([hash, status]) => {
            if (status === 200) setRow(id, hash, { status: 'fetched', available: 'yes', detail: '' });
            else setFailure(id, hash, status);
        });
        let waiting = true;
        const poll = async () => {
            while (waiting) {
                const state = await fetch(`${API_BASE}/api/samples/download/zip/progress/${requestId}`).then(r => r.ok ? r.json() : {}).catch(() => ({}));
                if (!waiting) return;
                if (state.total) {
                    applyResults(state.results);
                    if (rowOf(id, state.current)?.status === 'queued') setRow(id, state.current, { status: 'downloading' });
                    progress({ percent: (state.done + state.fraction) / state.total * 100, label: `Collecting samples from ${PROVIDERS[id].name}`, meta: `${state.done} of ${state.total} finished` });
                }
                await new Promise(resolve => setTimeout(resolve, 600));
            }
        };
        progress({ label: `Collecting samples from ${PROVIDERS[id].name}`, meta: `0 of ${hashes.length} finished` });
        poll();
        let response;
        try {
            response = await post('download/zip', { provider: id, hashes, password: 'infected', api_key: savedKey(id), request_id: requestId });
        } finally {
            waiting = false;
        }
        noteAccess(id, response.status, true);
        if (!response.ok) {
            const error = await responseError(response);
            applyResults(Object.fromEntries(error.failed.map(([hash, status]) => [hash, Number(status || 0)])));
            throw error;
        }
        const failed = new Map((response.headers.get('X-Failed-Samples') || '').split(';').filter(Boolean).map(v => v.split(':')));
        applyResults(Object.fromEntries(hashes.map(hash => [hash, failed.has(hash) ? Number(failed.get(hash) || 0) : 200])));
        const blob = await readBlob(response, (share, received) => progress({ percent: share === null ? null : share * 100, label: 'Saving archive', meta: formatBytes(received) }));
        const name = archiveName(response, id);
        await saveBlob(name, blob);
        const integrity = id === 'malwarebazaar' ? 'Protected member verified' : 'Hash verified';
        hashes.filter(hash => !failed.has(hash)).forEach(hash => setRow(id, hash, { status: 'saved', detail: `Saved in ${name} · ${integrity}` }));
    };

    const runDownload = async (id, entered) => {
        if (running) return;
        if (PROVIDERS[id].checksOnly || handlingReasons().length) return showNotification((PROVIDERS[id].checksOnly ? startReasons(id) : handlingReasons()).join(' '));
        const hashes = [...new Set(entered.filter(hash => rowOf(id, hash)?.available !== 'no').map(hash => rowOf(id, hash)?.hash || hash))];
        if (!hashes.length) return showNotification(`${PROVIDERS[id].name} has none of these samples.`);
        begin();
        hashes.forEach(hash => setRow(id, hash, { status: 'queued', detail: '' }));
        let problem = '';
        try {
            problem = await (mode() === 'direct' ? downloadDirect : downloadZip)(id, hashes) || '';
        } catch (error) {
            problem = error.status === undefined ? error.message || 'The download failed.' : error.failed.length ? '' : failure(id, error.status, error.message)[1];
            hashes.forEach(hash => {
                if (!['queued', 'downloading', 'fetched'].includes(rowOf(id, hash)?.status)) return;
                if (error.status === undefined || error.failed.length) setRow(id, hash, { status: 'failed', detail: problem });
                else setFailure(id, hash, error.status, error.message);
            });
        }
        const done = hashes.filter(hash => rowOf(id, hash)?.status === 'saved').length, missed = hashes.length - done;
        finish({
            state: done ? 'completed' : 'failed', percent: done ? 100 : null,
            label: !done ? 'Nothing was downloaded' : missed ? `Finished, ${plural(missed, 'sample')} missing` : 'Download completed',
            detail: problem, meta: `${done} of ${hashes.length} downloaded`,
        });
    };

    const showDetails = row => {
        const i = row.info, hash = value => value ? `<code class="hd-mono">${esc(value)}</code> <button type="button" class="hd-copy" data-copy-hash="${esc(value)}" title="Copy hash" aria-label="Copy hash">${icon('content_copy')}</button>` : '';
        const facts = [['SHA-256', hash(i.sha256)], ['MD5', hash(i.md5)], ['SHA-1', hash(i.sha1)], ['File name', esc(i.file_name)], ['File type', esc(i.file_type)], ['File size', i.file_size ? formatBytes(i.file_size) : ''],
            ['Malware family', esc(i.family)], ['First seen', i.first_seen ? esc(formatDate(i.first_seen)) : ''], ['Tags', esc((i.tags || []).join(', '))], ['Source', esc(i.source)], ['Collected', i.collected_at ? esc(formatDate(i.collected_at)) : '']];
        const modal = openModal({ title: 'Sample Details', tag: badge('neutral', PROVIDERS[row.provider].name),
            body: `<dl class="hd-meta-list">${facts.map(([name, value]) => `<dt>${name}</dt><dd>${value || '<span class="hd-muted">Not provided</span>'}</dd>`).join('')}</dl>`,
            footer: safeUrl(i.url) ? `<a class="sigma-btn-secondary" href="${esc(i.url)}" target="_blank" rel="noopener noreferrer">Open on ${PROVIDERS[row.provider].name} ${icon('open_in_new')}</a>` : '' });
        modal.addEventListener('click', copyClicked);
    };
    const copyClicked = async event => {
        const hash = event.target.closest('[data-copy-hash]')?.dataset.copyHash;
        if (hash) showNotification(await copyText(hash) ? 'Hash copied.' : 'The hash could not be copied.');
    };

    const selectFolder = async () => {
        try {
            directoryHandle = await window.showDirectoryPicker({ mode: 'readwrite' });
            byId('folder-name').textContent = directoryHandle.name;
            updateForm();
        } catch (error) {
            if (error.name !== 'AbortError') showNotification(`The folder could not be opened: ${error.message}`);
        }
    };
    const copyResults = async wanted => {
        const hashes = [...new Set([...records.values()].filter(row => wanted.includes(row.status)).map(row => row.hash))];
        showNotification(await copyText(hashes.join('\n')) ? `Copied ${plural(hashes.length, 'hash', 'hashes')}.` : 'The hashes could not be copied.');
    };

    const bind = () => {
        if (bound) return;
        bound = true;
        byId('hashes').addEventListener('input', updateForm);
        byId('consent').addEventListener('change', updateForm);
        byId('folder').addEventListener('click', selectFolder);
        byId('providers').addEventListener('change', event => chooseProvider(event.target.value));
        byId('check').addEventListener('click', () => runChecks(provider, parseHashes().valid));
        byId('start').addEventListener('click', () => runDownload(provider, parseHashes().valid));
        byId('clear').addEventListener('click', () => {
            byId('hashes').value = '';
            records.clear();
            aliases.clear();
            byId('progress').replaceChildren();
            renderResults();
            updateForm();
        });
        byId('copy-failed').addEventListener('click', () => copyResults(FAILED));
        byId('copy-success').addEventListener('click', () => copyResults(['saved']));
        byId('results').addEventListener('click', event => {
            copyClicked(event);
            const button = event.target.closest('[data-act]');
            if (!button || running) return;
            const { act, hash, provider: id } = button.dataset;
            if (act === 'details') showDetails(rowOf(id, hash));
            else if (act === 'check') runChecks(id, [hash]);
            else runDownload(id, [hash]);
        });
        byId('access').addEventListener('click', event => { if (event.target.closest('[data-open-settings]')) window.openSettingsSection?.('api'); });
        byId('quota').addEventListener('click', async event => {
            const button = event.target.closest('[data-quota]'), id = provider;
            if (!button) return;
            button.disabled = true;
            try {
                const response = await post('quota', { provider: id, api_key: savedKey(id) });
                noteAccess(id, response.status, false);
                if (!response.ok) throw await responseError(response);
                quotas[id] = await response.json();
            } catch (error) { quotas[id] = { error: failure(id, error.status, error.message)[1] }; }
            updateAccess();
            updateForm();
        });
        const guide = byId('guide');
        guide.open = localStorage.getItem('mantis_sample_guide') !== 'closed';
        guide.addEventListener('toggle', () => localStorage.setItem('mantis_sample_guide', guide.open ? 'open' : 'closed'));
        document.querySelectorAll('input[name="samples-output-mode"]').forEach(input => input.addEventListener('change', updateForm));
        if (!window.showDirectoryPicker) {
            byId('folder').hidden = true;
            byId('folder-name').textContent = 'Using standard browser downloads folder';
        }
        const last = localStorage.getItem('mantis_sample_provider');
        chooseProvider(PROVIDERS[last] ? last : !savedKey('virustotal') && savedKey('malwarebazaar') ? 'malwarebazaar' : 'virustotal');
        renderResults();
    };

    document.addEventListener('mantis:key-status', () => { if (bound) { updateAccess(); updateForm(); } });

    window.openSamplesDownloader = () => {
        bind();
        updateAccess();
        updateForm();
        if (!serverKnown) fetch(`${API_BASE}/api/samples/providers`).then(r => r.ok ? r.json() : null).then(answer => {
            if (!answer?.server_keys) return;
            serverKeys = answer.server_keys;
            serverKnown = true;
            updateAccess();
            updateForm();
        }).catch(() => {});
    };
})();

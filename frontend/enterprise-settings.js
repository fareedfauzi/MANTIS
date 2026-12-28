/**
 * Settings, API Keys: Enterprise Threat Intelligence.
 * Credentials go to the encrypted store of the account and are never read back. The page shows only which fields are saved.
 */
(() => {
    const root = document.getElementById('ak-eti-section');
    if (!root) return;
    const { escapeHtml: esc, icon, badge, getJson, formatDate } = window.MantisUtils;
    const API = '/api/enterprise';

    // What the five words mean. The server decides which one applies to a feature.
    const SHOWN = {
        available: ['low', 'Available', 'The provider answered a request for this feature with your account'],
        restricted: ['medium', 'Restricted', 'The provider refused this feature for your account'],
        unverified: ['neutral', 'Not verified', 'MANTIS has not seen an answer for this feature with your account'],
        unconfigured: ['neutral', 'Not configured', 'No key is saved'],
        not_built: ['neutral is-muted', 'Not implemented', 'MANTIS does not have this feature yet']
    };
    const CARDS = {
        crowdstrike_intel: { types: 'ip domain hash url', docs: 'https://developer.crowdstrike.com/', text: 'Indicators with confidence, actors and malware families, report references and existing sandbox reports.',
            hint: 'Create an API client with the READ scopes listed under Features. Do not give it a WRITE scope.',
            fields: [['client_id', 'Client ID', 'text'], ['client_secret', 'Client secret', 'password'], ['region', 'Cloud region', 'region'], ['member_cid', 'Member CID (optional)', 'text']] },
        recorded_future_intel: { types: 'ip domain hash url', docs: 'https://support.recordedfuture.com/', text: 'Risk score with its evidence and mitigations, related entities, links, risk history and analyst note references.',
            hint: 'Every lookup counts as one request of your quota. Links, history and notes are requested only when you open them.', fields: [['token', 'API token', 'password']] },
        gti: { types: 'ip domain hash url', docs: 'https://gtidocs.virustotal.com/', text: 'Assessment and related actors, malware, campaigns and reports. It uses your VirusTotal key, so there is no second key.', fields: [] }
    };
    const REGIONS = { 'us-1': 'US-1', 'us-2': 'US-2', 'eu-1': 'EU-1', 'us-gov-1': 'US-GOV-1', 'us-gov-2': 'US-GOV-2' };
    const open = new Set(), results = {}, drafts = {};
    let state = null, busy = '', failed = '', loadId = 0;

    const vtKey = () => (localStorage.getItem('ioc_vt_key') || '').trim();
    const chip = shown => { const [tone, text, title] = SHOWN[shown]; return badge(tone, text, title); };

    function statusOf(p) {
        if (!p.configured) return ['', 'Not configured'];
        if (p.key_rejected) return ['is-dirty', 'Key rejected'];
        const shown = p.features.map(f => f.shown);
        if (p.auth_state === 'auth_succeeded') return shown.includes('restricted') ? ['is-ready', 'Verified, partly restricted'] : ['is-ready', 'Verified'];
        return ['', 'Saved, not verified'];
    }

    function features(p) {
        const count = name => p.features.filter(f => f.shown === name).length;
        const summary = Object.keys(SHOWN).filter(count).map(name => `${count(name)} ${SHOWN[name][1].toLowerCase()}`).join(', ');
        return `<details class="eti-features" data-eti-details="${p.provider}"${open.has(`features:${p.provider}`) ? ' open' : ''}><summary>Features <span>${esc(summary)}</span></summary>
            <ul>${p.features.map(f => `<li><span><strong>${esc(f.label)}</strong><small>${esc(f.needs)}</small></span>${chip(f.shown)}</li>`).join('')}</ul>
            <p>Subscription: Unknown. MANTIS never guesses the name of a plan, it shows only what the provider answered.${p.checked_at ? ` Last answer ${esc(formatDate(p.checked_at, true))}.` : ''}</p></details>`;
    }

    function resultHtml(p) {
        const r = results[p.provider];
        if (!r) return '';
        if (r.error) return `<p class="eti-message is-problem" role="alert">${icon('error')} ${esc(r.error)}</p>`;
        if (r.done) return `<p class="eti-message" role="status">${icon('check_circle')} ${esc(r.done)}</p>`;
        const quotas = (r.quotas || []).map(q => {
            const share = Math.min(100, q.used / q.allowed * 100);
            return `<div class="eti-quota"><span>${esc(`${q.name[0].toUpperCase()}${q.name.slice(1)} requests`)}<b>${esc(`${q.used.toLocaleString()} of ${q.allowed.toLocaleString()}`)}</b></span><i role="img" aria-label="${Math.round(share)}% used"><i style="width:${share}%"></i></i></div>`;
        }).join('');
        const lists = (r.threat_lists || []).length ? `<p class="eti-message">Threat lists this key can read: ${esc(r.threat_lists.join(', '))}.</p>` : '';
        const unclear = (r.unclear || []).length ? `<p class="eti-message">${icon('info')} No clear answer for: ${esc(r.unclear.map(id => p.features.find(f => f.id === id)?.label || id).join(', '))}.</p>` : '';
        return `${quotas}${lists}${unclear}`;
    }

    function field(p, [name, label, kind]) {
        const id = `eti-${p.provider}-${name}`, saved = p.saved_fields.includes(name), draft = drafts[p.provider]?.[name];
        if (kind === 'region') return `<div class="ak-sub-field"><label for="${id}">${label}</label><select id="${id}" name="${name}" class="ak-input" required>
            <option value="">Select the region of your account</option>${state.regions.map(r => `<option value="${esc(r)}"${r === (draft ?? p.settings.region) ? ' selected' : ''}>${esc(REGIONS[r] || r)}</option>`).join('')}</select></div>`;
        const secret = kind === 'password';
        return `<div class="ak-sub-field"><label for="${id}">${label}</label><div class="ak-input-wrap"><input type="${kind}" id="${id}" name="${name}" class="ak-input" value="${esc(draft || '')}" placeholder="${saved ? 'Saved. Leave empty to keep it.' : ''}" autocomplete="${secret ? 'new-password' : 'off'}" spellcheck="false" maxlength="4096">
            ${secret ? `<button type="button" class="ak-eye-btn" data-eti="reveal" title="Show" aria-label="Show ${esc(label)}" aria-pressed="false">${icon('visibility')}</button>` : ''}</div></div>`;
    }

    function card(p) {
        const spec = CARDS[p.provider], [tone, text] = statusOf(p), editing = open.has(`edit:${p.provider}`), working = busy === p.provider;
        const why = !state.live ? 'Not possible yet, because the connection is not enabled in this version' : !p.configured ? 'Save the key first' : 'Asks the provider which features your account can use';
        return `<div class="ak-list-row" data-eti-card="${p.provider}" data-types="${spec.types}" data-configured="${p.configured}">
            <div class="ak-list-main"><div class="ak-list-identity"><span class="ak-logo-box eti-logo">${icon('shield')}</span><div class="ak-list-info">
                <div class="ak-list-title-line"><strong class="ak-list-name">${esc(p.label)}</strong><span class="ak-sep">·</span><span class="ak-list-cat">Commercial</span></div>
                <div class="ak-list-desc">${esc(spec.text)}</div>
                <div class="ak-list-meta">${esc([p.settings.region ? `Region ${REGIONS[p.settings.region] || p.settings.region}` : '', state.live && p.configured ? `${p.calls_today} request${p.calls_today === 1 ? '' : 's'} today since MANTIS started` : '', 'IP, domain, URL and hash'].filter(Boolean).join(' · '))}</div></div></div>
            <div class="ak-list-actions"><span class="ak-status-indicator ${tone}"><span class="ak-status-dot" aria-hidden="true"></span><span>${esc(text)}</span></span>
                ${spec.fields.length ? `<button type="button" class="ak-act-btn" data-eti="edit" aria-expanded="${editing}">${icon('key')} <span>${editing ? 'Close' : p.configured ? 'Edit' : 'Configure'}</span></button>`
                : `<button type="button" class="ak-act-btn" data-eti="vt">${icon('key')} <span>VirusTotal Key</span></button>`}
                <button type="button" class="ak-act-btn" data-eti="probe" title="${esc(why)}"${state.live && p.configured && !working ? '' : ' disabled'}>${icon('sync', working ? 'ms-spin' : '')} <span>Verify Access</span></button>
                <a href="${esc(spec.docs)}" target="_blank" rel="noopener noreferrer" class="ak-act-icon" title="Documentation" aria-label="Documentation of ${esc(p.label)}">${icon('open_in_new')}</a></div></div>
            ${editing ? `<form class="ak-row-editor" data-eti-form="${p.provider}" novalidate><div class="ak-misp-fields">${spec.fields.map(f => field(p, f)).join('')}</div>
                <p class="ak-field-helper">${esc(spec.hint)}</p>
                <div class="eti-actions"><button type="submit" class="ai-btn ai-btn-secondary"${working ? ' disabled' : ''}>${icon('save')} Save Credentials</button>
                ${p.configured ? `<button type="button" class="ai-btn ai-btn-ghost" data-eti="remove"${working ? ' disabled' : ''}>${icon('delete')} Remove</button>` : ''}</div></form>` : ''}
            <div class="eti-result" aria-live="polite">${resultHtml(p)}</div>${features(p)}</div>`;
    }

    function render() {
        const intro = `<div class="ak-section-head"><h4>Enterprise Threat Intelligence</h4><p>Commercial sources, read only. Credentials are encrypted in your account, and no page can show them again.</p></div>`;
        if (!state) {
            root.innerHTML = `${intro}<p class="eti-message" role="status">${failed ? `${icon('error')} ${esc(failed)} <button type="button" class="ak-act-btn" data-eti="reload">Try Again</button>` : `${icon('progress_activity', 'ms-spin')} Loading`}</p>`;
            return;
        }
        root.innerHTML = `${intro}
            ${state.live ? '' : `<p class="eti-notice">${icon('info')}<span><strong>Not connected yet.</strong> You can save credentials here, but this version of MANTIS sends no request to CrowdStrike or Recorded Future and no Google Threat Intelligence request. The connection must first be tested with a licensed account. VirusTotal works as before.</span></p>`}
            <div class="ak-cards-stack">${state.providers.map(card).join('')}</div>
            <p class="eti-policy">${icon('lock')}<span>Records of these sources are visible only to the account that asked. They stay in memory for up to 10 minutes and are not sent to AI services, saved in cases or the search history, or exported.</span></p>`;
        window.MantisApiKeysUI?.applyFilters();
    }

    /** Draws the page again and keeps the keyboard focus. */
    function redraw() {
        const active = root.contains(document.activeElement) ? document.activeElement : null, holder = active?.closest('[data-eti-card]')?.dataset.etiCard;
        const selector = active?.id ? `#${CSS.escape(active.id)}` : active?.dataset.eti ? `[data-eti-card="${holder}"] [data-eti="${active.dataset.eti}"]` : active?.type === 'submit' ? `[data-eti-card="${holder}"] [data-eti="edit"]` : '';
        render();
        if (selector) root.querySelector(selector)?.focus({ preventScroll: true });
    }

    async function load() {
        const mine = ++loadId;
        try {
            const headers = /^[\x21-\x7e]+$/.test(vtKey()) ? { 'x-vt-key': vtKey() } : {};
            const answer = await getJson(`${API}/providers/status`, { headers });
            if (mine !== loadId) return;
            state = answer; failed = '';
        } catch (error) {
            if (mine !== loadId) return;
            failed = error.message;
        }
        redraw();
    }

    async function send(provider, method, path, body, done) {
        busy = provider; delete results[provider]; redraw();
        try {
            const answer = await getJson(`${API}/${provider}/${path}`, { method, headers: { 'Content-Type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) });
            loadId += 1; // an older status answer must not replace this one
            const gti = state.providers.find(p => p.provider === 'gti');
            state = { ...answer, providers: answer.providers.map(p => p.provider === 'gti' && provider !== 'gti' && gti ? gti : p) };
            results[provider] = answer.result ? (answer.result.lookup_status ? { error: answer.result.note } : answer.result) : { done };
            if (done) { delete drafts[provider]; open.delete(`edit:${provider}`); window.MantisApiKeysUI?.statusChanged(); }
        } catch (error) { results[provider] = { error: error.message }; }
        busy = '';
        redraw();
    }

    const ACTIONS = {
        reload: load,
        edit(provider) { const key = `edit:${provider}`; if (open.has(key)) { open.delete(key); delete drafts[provider]; } else open.add(key); redraw(); },
        vt() {
            const row = document.querySelector('#ak-standard-grid [data-provider="virustotal"]');
            window.MantisApiKeysUI?.resetFilters();
            if (row.querySelector('.ak-row-editor').hidden) row.querySelector('[data-toggle-editor]').click();
            row.scrollIntoView({ block: 'center' });
            row.querySelector('input').focus({ preventScroll: true });
        },
        probe: provider => send(provider, 'POST', 'probe', { vt_key: provider === 'gti' ? vtKey() : '' }),
        reveal(provider, button) {
            const input = button.previousElementSibling, show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            button.setAttribute('aria-pressed', String(show)); button.title = show ? 'Hide' : 'Show'; button.innerHTML = icon(show ? 'visibility_off' : 'visibility');
        },
        async remove(provider) {
            const label = state.providers.find(p => p.provider === provider).label;
            if (await window.mantisConfirm(`Remove the saved credentials of ${label}? You need to enter them again to use it.`)) send(provider, 'DELETE', 'credentials', null, 'The credentials were removed.');
        }
    };
    root.addEventListener('click', event => {
        const button = event.target.closest('[data-eti]');
        if (button) ACTIONS[button.dataset.eti](button.closest('[data-eti-card]')?.dataset.etiCard, button);
    });
    root.addEventListener('input', event => {
        const provider = event.target.closest('[data-eti-form]')?.dataset.etiForm;
        if (provider) (drafts[provider] ||= {})[event.target.name] = event.target.value;
    });
    root.addEventListener('toggle', event => {
        const provider = event.target.dataset.etiDetails, key = `features:${provider}`;
        if (provider) { if (event.target.open) open.add(key); else open.delete(key); }
    }, true);
    root.addEventListener('submit', event => {
        event.preventDefault();
        const provider = event.target.dataset.etiForm;
        send(provider, 'PUT', 'credentials', { values: Object.fromEntries(new FormData(event.target)) }, 'The credentials were saved. They are not verified yet.');
    });
    document.addEventListener('mantis:user-changed', () => { state = null; open.clear(); for (const store of [results, drafts]) Object.keys(store).forEach(key => delete store[key]); render(); load(); });
    // The VirusTotal key belongs to another part of the page.
    let lastKey = vtKey();
    document.addEventListener('mantis:key-status', () => { if (!state || lastKey !== vtKey()) { lastKey = vtKey(); load(); } });

    window.MantisEnterprise = { live: () => state?.live === true, reload: load };
    render();
    load();
})();

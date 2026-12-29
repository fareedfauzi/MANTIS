/**
 * Settings, API Keys: commercial providers in four groups.
 * Credentials go to the encrypted store of the account and are never read back. The page shows only which fields are saved.
 * The state of the connection and what the subscription covers are two answers, so the page shows them apart.
 */
(() => {
    const root = document.getElementById('ak-eti-section');
    if (!root) return;
    const { escapeHtml: esc, icon, badge, getJson, formatDate } = window.MantisUtils;
    const API = '/api/enterprise';

    // What the words of a capability mean. The server decides which one applies.
    const SHOWN = {
        available: ['low', 'Available', 'The provider answered a request for this with your account'],
        restricted: ['medium', 'Restricted', 'The provider refused this for your account'],
        unverified: ['neutral', 'Not verified', 'MANTIS has not seen an answer for this with your account'],
        unconfigured: ['neutral', 'Not configured', 'No key is saved'],
        not_built: ['neutral is-muted', 'Not supported', 'MANTIS does not have this feature']
    };
    const CONNECTIONS = {
        not_configured: ['', 'Not configured', ''],
        ready: ['', 'Ready to verify', 'The provider has not confirmed the credentials yet.'],
        connected: ['is-ready', 'Connected', 'The provider accepted the credentials.'],
        limited: ['is-dirty', 'Limited access', 'The provider accepted the credentials but refused at least one capability.'],
        auth_failed: ['is-problem', 'Authentication failed', 'The provider did not accept the credentials. They can be wrong, expired or revoked.'],
        rate_limited: ['is-dirty', 'Rate limited', 'The request limit was reached.'],
        unavailable: ['is-problem', 'Unavailable', 'The provider gave no usable answer to the last request.']
    };
    // The state of a provider outside Enterprise Intelligence. The server gives one word for the key and for what the last answers said.
    const STATES = {
        not_configured: ['', 'Not configured', ''],
        unverified: ['', 'Configured, not verified', 'The provider has not confirmed the credentials yet. Choose Verify to check them.'],
        available: ['is-ready', 'Available', 'The provider accepted the credentials.'],
        invalid_credentials: ['is-problem', 'Invalid credentials', 'The provider did not accept the credentials. They can be wrong, expired or revoked.'],
        permission_denied: ['is-problem', 'Permission denied', 'The credentials work, but they may not read this. See Capabilities.'],
        subscription_required: ['is-dirty', 'Subscription required', 'The plan of the account does not include this. See Capabilities.'],
        rate_limited: ['is-dirty', 'Rate limited', 'The request limit was reached.'],
        unavailable: ['is-problem', 'Temporarily unavailable', 'The provider gave no usable answer to the last request.']
    };
    const GROUPS = [
        ['infrastructure', 'Infrastructure Intelligence', 'DNS records for IOC Search and Infra Search.'],
        ['exposure', 'Exposure Intelligence', 'Checks of approved assets in Exposure Management. MANTIS reads figures and states, never a leaked record, a secret or a file.'],
        ['vulnerability', 'Vulnerability and Assessment Intelligence', 'Results of assessments that already ran at the provider. MANTIS cannot start a scan.']
    ];
    const KEY = [['api_key', 'API key', 'password']];
    const CARDS = {
        securitytrails: { types: 'domain', icon: 'dns', docs: 'https://docs.securitytrails.com/docs/overview', text: 'Current and former DNS records of a domain, with dates.', hint: 'Each lookup and each page of the history uses one request of your quota.', fields: KEY },
        snusbase: { types: 'domain', icon: 'key', docs: 'https://docs.snusbase.ge/', text: 'Number of matches for an approved domain in the index, with the number for each source.', hint: 'MANTIS uses only the count request. Verify asks for the count of example.com and uses one request.', fields: KEY },
        leakradar: { types: 'domain', icon: 'key', docs: 'https://docs.leakradar.io/', text: 'Figures from stealer logs and combolists for an approved domain.', hint: 'MANTIS uses only the two summaries of a domain. It never unlocks or lists a record.', fields: KEY },
        hackcheck: { types: 'domain', icon: 'key', docs: 'https://hackcheck.io/', text: 'Whether an approved domain is in the index. HackCheck has no figures or dates for this.', hint: 'Allow the address of this computer in your HackCheck account. Verify checks example.com and uses one request.', fields: KEY },
        grayhatwarfare: { types: 'cloud', icon: 'cloud', docs: 'https://buckets.grayhatwarfare.com/docs/api/v2', text: 'Whether an approved storage bucket is in the index of public buckets.', hint: 'The index can be old. An entry does not show that the bucket is public now.', fields: KEY },
        gitguardian: { types: 'repository', icon: 'code', docs: 'https://api.gitguardian.com/docs', text: 'Incidents of approved repositories in your workspace, without the secret.', hint: 'Create a token with the scopes incidents:read and sources:read. Do not give it a write scope.',
            fields: [['api_key', 'API token', 'password'], ['region', 'Workspace region', 'region']] },
        intruder: { types: 'ip domain', icon: 'bug_report', docs: 'https://developers.intruder.io/', text: 'Issues of completed scans for approved assets.', hint: 'Create an access token in Intruder. MANTIS only reads targets, scans and issues.', fields: [['api_key', 'Access token', 'password']] },
        crowdstrike_intel: { types: 'ip domain hash url', docs: 'https://developer.crowdstrike.com/', text: 'Indicators, actors, malware families, vulnerabilities, report references and existing sandbox reports.',
            hint: 'Create an API client with the READ scopes listed under Capabilities. Do not give it a WRITE scope.',
            fields: [['client_id', 'Client ID', 'text'], ['client_secret', 'Client secret', 'password'], ['region', 'Cloud region', 'region'], ['member_cid', 'Member CID (optional)', 'text']] },
        recorded_future_intel: { types: 'ip domain hash url', docs: 'https://docs.recordedfuture.com/', text: 'Risk scores with evidence, actors, malware, vulnerabilities, links, risk history and analyst note references.',
            hint: 'Every request counts for your quota. The modules of the token decide what it can read.', fields: [['token', 'API token', 'password']] },
        gti: { types: 'ip domain hash url', docs: 'https://gtidocs.virustotal.com/', text: 'Google assessment, actors, malware, campaigns, vulnerabilities and report references.',
            hint: 'It is the same API as VirusTotal. Leave the field empty to use your VirusTotal key, or enter a separate key.', fields: [['api_key', 'API key (optional)', 'password']] }
    };
    const REGIONS = { us: 'United States', eu: 'Europe', 'us-1': 'US-1', 'us-2': 'US-2', 'eu-1': 'EU-1', 'us-gov-1': 'US-GOV-1', 'us-gov-2': 'US-GOV-2' };
    // The rules are in enterprise_providers.RULES and cannot be changed on a page.
    const HANDLING = [
        ['Requests', 'Only after a click of an analyst. Nothing is collected on a schedule.'],
        ['Visible to', 'The account that asked. Administrators and members of a shared case do not see the answer.'],
        ['Kept in memory', 'Answers up to 10 minutes. Titles, links and short assessments of opened records up to 24 hours.'],
        ['Cases', 'A reference to the record. Its short assessment only if you confirm that your license allows it.'],
        ['Reports', 'Title, date and link. The text stays at the provider.'],
        ['AI services and Hermes', 'Never sent.'],
        ['Export', 'Never included.'],
        ['Samples', 'Never uploaded to these providers.']
    ];
    const open = new Set(), results = {}, drafts = {};
    let state = null, busy = '', failed = '', loadId = 0, announced = '';

    const vtKey = () => (localStorage.getItem('ioc_vt_key') || '').trim();
    const chip = shown => { const [tone, text, title] = SHOWN[shown]; return badge(tone, text, title); };
    const all = () => state ? [...state.providers, ...state.external] : [];
    const rowOf = provider => all().find(p => p.provider === provider);
    const stateOf = p => p.state ? STATES[p.state] : CONNECTIONS[p.connection];
    const waitText = p => p.retry_seconds ? ` MANTIS can ask again in ${p.retry_seconds > 90 ? `${Math.round(p.retry_seconds / 60)} minutes` : `${p.retry_seconds} seconds`}.` : '';

    /** The state of the connection in one line, with the next step. */
    function stateNote(p) {
        if (!p.configured) return p.provider === 'gti' && p.personal ? 'Turned on, but there is no VirusTotal key. Save that key, or enter a separate one here.' : '';
        if (p.state) return p.state === 'available' ? '' : `${STATES[p.state][2]}${waitText(p)}`;
        if (p.connection === 'connected') return '';
        return `${CONNECTIONS[p.connection][2]}${waitText(p)}${p.connection === 'ready' ? ' Choose Verify to check them.' : p.connection === 'limited' ? ' See Capabilities.' : ''}`;
    }

    function capabilities(p) {
        const count = name => p.features.filter(f => f.shown === name).length;
        const summary = p.configured ? Object.keys(SHOWN).filter(count).map(name => `${count(name)} ${SHOWN[name][1].toLowerCase()}`).join(', ') : `${p.features.filter(f => f.built).length} supported`;
        return `<details class="eti-features" data-eti-details="features:${p.provider}"${open.has(`features:${p.provider}`) ? ' open' : ''}><summary>Capabilities <span>${esc(summary)}</span></summary>
            <ul>${p.features.map(f => `<li><span><strong>${esc(f.label)}</strong><small>${esc(f.needs)}</small></span>${p.configured || !f.built ? chip(f.shown) : ''}</li>`).join('')}</ul>
            <p>The small text is what the provider requires. MANTIS does not know your subscription and shows only what the provider answered.${p.checked_at ? ` Last answer ${esc(formatDate(p.checked_at, true))}.` : ''}</p></details>`;
    }

    function resultHtml(p) {
        const r = results[p.provider];
        if (!r) return '';
        if (r.error) return p.state === 'rate_limited' ? '' : `<p class="eti-message is-problem" role="alert">${icon('error')} ${esc(r.error)}</p>`;
        if (r.done) return `<p class="eti-message" role="status">${icon('check_circle')} ${esc(r.done)}</p>`;
        const quotas = (r.quotas || []).map(q => {
            const share = Math.min(100, q.used / q.allowed * 100);
            return `<div class="eti-quota"><span>${esc(`${q.name[0].toUpperCase()}${q.name.slice(1)} requests`)}<b>${esc(`${q.used.toLocaleString()} of ${q.allowed.toLocaleString()}`)}</b></span><i role="img" aria-label="${Math.round(share)}% used"><i style="width:${share}%"></i></i></div>`;
        }).join('');
        const lists = (r.threat_lists || []).length ? `<p class="eti-message">Threat lists this key can read: ${esc(r.threat_lists.join(', '))}.</p>` : '';
        const unclear = (r.unclear || []).length ? `<p class="eti-message">${icon('info')} No clear answer for: ${esc(r.unclear.map(id => p.features.find(f => f.id === id)?.label || id).join(', '))}.</p>` : '';
        const said = r.message ? `<p class="eti-message" role="status">${icon('check_circle')} ${esc(r.message)}</p>` : '';
        return `${said}${quotas}${lists}${unclear}`;
    }

    function field(p, [name, label, kind], shared) {
        const key = `${p.provider}${shared ? ':shared' : ''}`, id = `eti-${key.replace(':', '-')}-${name}`, saved = !shared && p.saved_fields.includes(name), draft = drafts[key]?.[name];
        if (shared && name === 'api_key') label = 'API key';
        if (kind === 'region') return `<div class="ak-sub-field"><label for="${id}">${label}</label><select id="${id}" name="${name}" class="ak-input" required>
            <option value="">Select the region of your account</option>${(p.regions || state.regions).map(r => `<option value="${esc(r)}"${r === (draft ?? (shared || p.source === 'shared' ? '' : p.settings.region)) ? ' selected' : ''}>${esc(REGIONS[r] || r)}</option>`).join('')}</select></div>`;
        const secret = kind === 'password';
        return `<div class="ak-sub-field"><label for="${id}">${label}</label><div class="ak-input-wrap"><input type="${kind}" id="${id}" name="${name}" class="ak-input" value="${esc(draft || '')}" placeholder="${saved ? 'Saved. Leave empty to keep it.' : ''}" autocomplete="${secret ? 'new-password' : 'off'}" spellcheck="false" maxlength="4096">
            ${secret ? `<button type="button" class="ak-eye-btn" data-eti="reveal" title="Show" aria-label="Show ${esc(label)}" aria-pressed="false">${icon('visibility')}</button>` : ''}</div></div>`;
    }

    /** One key for everyone, only for an administrator of a Team Server. */
    function sharedForm(p, working) {
        if (!state.can_share) return '';
        return `<details class="eti-features" data-eti-details="shared:${p.provider}"${open.has(`shared:${p.provider}`) ? ' open' : ''}><summary>Shared credentials for this server <span>${p.shared ? 'Saved' : 'None saved'}</span></summary>
            <form class="eti-form" data-eti-form="${p.provider}" data-eti-shared novalidate>
            <p class="ak-field-helper">Accounts without their own credentials use these. Nobody can read them, and ${p.group === 'exposure' ? 'everyone who may use them sees the checks made with them' : 'each account sees only the answers to its own requests'}.</p>
            <div class="ak-misp-fields">${CARDS[p.provider].fields.map(f => field(p, f, true)).join('')}</div>
            <label class="hd-check"><input type="checkbox" name="license_confirmed" value="1"> Our license covers the accounts of this server</label>
            <div class="eti-actions"><button type="submit" class="ai-btn ai-btn-secondary"${working ? ' disabled' : ''}>${icon('save')} Save Shared Credentials</button>
            ${p.shared ? `<button type="button" class="ai-btn ai-btn-ghost" data-eti="removeShared"${working ? ' disabled' : ''}>${icon('delete')} Remove</button>` : ''}</div></form></details>`;
    }

    function card(p) {
        const spec = CARDS[p.provider], gti = p.provider === 'gti', [tone, text, title] = stateOf(p), editing = open.has(`edit:${p.provider}`), working = busy === p.provider, note = p.state && p.state !== 'rate_limited' && results[p.provider] ? '' : stateNote(p); // the last answer already says it
        const meta = !p.configured ? '' : [p.source === 'shared' ? 'Uses the shared credentials of this server' : gti ? (p.saved_fields.includes('api_key') ? 'Uses a separate key' : 'Uses your VirusTotal key') : '',
            p.settings.region ? `Region ${REGIONS[p.settings.region] || p.settings.region}` : '', `${p.calls_today} request${p.calls_today === 1 ? '' : 's'} today since MANTIS started`].filter(Boolean).join(' · ');
        return `<div class="ak-list-row" data-eti-card="${p.provider}" data-types="${spec.types}" data-configured="${p.configured}">
            <div class="ak-list-main"><div class="ak-list-identity"><span class="ak-logo-box eti-logo">${icon(spec.icon || 'shield')}</span><div class="ak-list-info">
                <div class="ak-list-title-line"><strong class="ak-list-name">${esc(p.label)}</strong><span class="ak-sep">·</span><span class="ak-list-cat">Commercial</span></div>
                <div class="ak-list-desc">${esc(spec.text)}</div>${meta ? `<div class="ak-list-meta">${esc(meta)}</div>` : ''}</div></div>
            <div class="ak-list-actions"><span class="ak-status-indicator ${tone}" title="${esc(title)}"><span class="ak-status-dot" aria-hidden="true"></span><span>${esc(text)}</span></span>
                ${p.configured ? `<button type="button" class="ak-act-btn" data-eti="probe" title="Sends small read requests that count for your quota."${working ? ' disabled' : ''}>${icon('sync', working ? 'ms-spin' : '')} <span>Verify</span></button>` : ''}
                <button type="button" class="ak-act-btn" data-eti="edit" aria-expanded="${editing}">${icon('key')} <span>${editing ? 'Close' : p.personal ? 'Edit' : 'Configure'}</span></button>
                <a href="${esc(spec.docs)}" target="_blank" rel="noopener noreferrer" class="ak-act-icon" title="Official documentation" aria-label="Official documentation of ${esc(p.label)}">${icon('open_in_new')}</a></div></div>
            ${note ? `<p class="eti-message eti-state${tone === 'is-problem' ? ' is-problem' : ''}">${icon(tone ? 'warning' : 'info')} ${esc(note)}</p>` : ''}
            ${editing ? `<div class="ak-row-editor"><form class="eti-form" data-eti-form="${p.provider}" novalidate>${state.can_share ? '<strong>Credentials of your account</strong>' : ''}<div class="ak-misp-fields">${spec.fields.map(f => field(p, f, false)).join('')}</div>
                <p class="ak-field-helper">${esc(spec.hint)}</p>
                <div class="eti-actions"><button type="submit" class="ai-btn ai-btn-secondary"${working ? ' disabled' : ''}>${icon('save')} ${gti && !p.personal ? 'Turn On' : 'Save Credentials'}</button>
                ${p.personal ? `<button type="button" class="ai-btn ai-btn-ghost" data-eti="remove"${working ? ' disabled' : ''}>${icon('delete')} ${gti ? 'Turn Off' : 'Remove'}</button>` : ''}</div></form>${sharedForm(p, working)}</div>` : ''}
            <div class="eti-result" aria-live="polite">${resultHtml(p)}</div>${capabilities(p)}</div>`;
    }

    function render() {
        const head = (title, text) => `<div class="ak-section-head"><h4>${title}</h4><p>${text}</p></div>`;
        const intro = '<div class="ak-section-head"><h4>Enterprise Intelligence</h4><p>Optional commercial sources. You need your own subscription and key. Credentials are encrypted, and no page can show them again.</p></div>';
        if (!state) {
            root.innerHTML = `${intro}<p class="eti-message" role="status">${failed ? `${icon('error')} ${esc(failed)} <button type="button" class="ak-act-btn" data-eti="reload">Try Again</button>` : `${icon('progress_activity', 'ms-spin')} Loading`}</p>`;
            return;
        }
        root.innerHTML = `<div data-eti-group>${intro}<div class="ak-cards-stack">${state.providers.map(card).join('')}</div>
            <details class="eti-features eti-handling" data-eti-details="handling"${open.has('handling') ? ' open' : ''}><summary>How MANTIS handles these records <span>Read only, private to your account</span></summary>
                <dl>${HANDLING.map(([name, text]) => `<div><dt>${esc(name)}</dt><dd>${esc(text)}</dd></div>`).join('')}</dl>
                <p>MANTIS does not know your contract. What the public documentation does not allow stays closed.</p></details></div>
            ${GROUPS.map(([id, title, text]) => `<div class="eti-group" data-eti-group>${head(title, text)}<div class="ak-cards-stack">${state.external.filter(p => p.group === id).map(card).join('')}</div></div>`).join('')}`;
        window.MantisApiKeysUI?.applyFilters();
    }

    /** Draws the page again and keeps the keyboard focus. */
    function redraw() {
        const active = root.contains(document.activeElement) ? document.activeElement : null, holder = active?.closest('[data-eti-card]')?.dataset.etiCard;
        const selector = active?.id ? `#${CSS.escape(active.id)}` : active?.dataset.eti ? `[data-eti-card="${holder}"] [data-eti="${active.dataset.eti}"]` : active?.type === 'submit' ? `[data-eti-card="${holder}"] [data-eti="edit"]` : '';
        render();
        if (selector) root.querySelector(selector)?.focus({ preventScroll: true });
    }

    /** Other pages show or hide their parts when a provider was configured or removed. */
    function announce() {
        const now = JSON.stringify(all().map(p => [p.provider, p.configured, p.source, p.profiles, p.reports]));
        if (now === announced) return;
        announced = now;
        document.dispatchEvent(new CustomEvent('mantis:enterprise-changed'));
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
        announce();
    }

    async function send(provider, method, path, body, done) {
        busy = provider; delete results[provider]; redraw();
        try {
            const answer = await getJson(`${API}/${provider}/${path}`, { method, headers: { 'Content-Type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) });
            loadId += 1; // an older status answer must not replace this one
            // Only a verification of Google Threat Intelligence names the VirusTotal key of this browser. Its state in other answers is not complete.
            const gti = rowOf('gti');
            state = { ...answer, providers: answer.providers.map(p => p.provider === 'gti' && gti && !(provider === 'gti' && answer.result) ? gti : p) };
            results[provider] = answer.result ? (answer.result.lookup_status ? { error: answer.result.note } : answer.result) : { done };
            if (done) {
                delete drafts[provider]; delete drafts[`${provider}:shared`]; open.delete(`edit:${provider}`);
                document.dispatchEvent(new CustomEvent('mantis:enterprise-key')); // answers of the old key must go
                window.MantisApiKeysUI?.statusChanged();
                if (provider === 'gti') await load();
            }
        } catch (error) { results[provider] = { error: error.message }; }
        busy = '';
        redraw();
        announce();
    }

    const ACTIONS = {
        reload: load,
        edit(provider) { const key = `edit:${provider}`; if (open.has(key)) { open.delete(key); delete drafts[provider]; delete drafts[`${provider}:shared`]; } else open.add(key); redraw(); },
        probe: provider => send(provider, 'POST', 'probe', { vt_key: provider === 'gti' ? vtKey() : '' }),
        reveal(provider, button) {
            const input = button.previousElementSibling, show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            button.setAttribute('aria-pressed', String(show)); button.title = show ? 'Hide' : 'Show'; button.innerHTML = icon(show ? 'visibility_off' : 'visibility');
        },
        async remove(provider) {
            const gti = provider === 'gti';
            if (await window.mantisConfirm(gti ? 'Turn off Google Threat Intelligence for your account? A separate key is removed. Your VirusTotal key stays.' : `Remove your credentials of ${rowOf(provider).label}? You need to enter them again to use it.`))
                send(provider, 'DELETE', 'credentials', null, gti ? 'Google Threat Intelligence is off.' : 'The credentials were removed.');
        },
        async removeShared(provider) {
            if (await window.mantisConfirm(`Remove the shared credentials of ${rowOf(provider).label}? Accounts without their own credentials lose access.`)) send(provider, 'DELETE', 'shared-credentials', null, 'The shared credentials were removed.');
        }
    };
    root.addEventListener('click', event => {
        const button = event.target.closest('[data-eti]');
        if (button) ACTIONS[button.dataset.eti](button.closest('[data-eti-card]')?.dataset.etiCard, button);
    });
    root.addEventListener('input', event => {
        const form = event.target.closest('[data-eti-form]');
        if (form && event.target.type !== 'checkbox') (drafts[`${form.dataset.etiForm}${'etiShared' in form.dataset ? ':shared' : ''}`] ||= {})[event.target.name] = event.target.value;
    });
    root.addEventListener('toggle', event => {
        const key = event.target.dataset.etiDetails;
        if (key) { if (event.target.open) open.add(key); else open.delete(key); }
    }, true);
    root.addEventListener('submit', event => {
        event.preventDefault();
        const form = event.target, provider = form.dataset.etiForm, { license_confirmed: confirmed, ...values } = Object.fromEntries(new FormData(form));
        if ('etiShared' in form.dataset) send(provider, 'PUT', 'shared-credentials', { values, license_confirmed: confirmed === '1' }, 'The shared credentials were saved. They are not verified yet.');
        else send(provider, 'PUT', 'credentials', { values }, provider === 'gti' ? 'Google Threat Intelligence is on. The access is not verified yet.' : 'The credentials were saved. They are not verified yet.');
    });
    document.addEventListener('mantis:user-changed', () => {
        state = null; open.clear();
        for (const store of [results, drafts]) Object.keys(store).forEach(key => delete store[key]);
        document.dispatchEvent(new CustomEvent('mantis:enterprise-key'));
        render(); announce(); load();
    });
    // The VirusTotal key belongs to another part of the page.
    let lastKey = vtKey();
    document.addEventListener('mantis:key-status', () => { if (!state || lastKey !== vtKey()) { lastKey = vtKey(); load(); } });

    window.MantisEnterprise = {
        reload: load, vtKey,
        /** The providers that this account can use now. When the list is empty, other pages show nothing about them. */
        configured: () => (state?.providers || []).filter(p => p.live && p.configured),
        /** Whether this account can ask one provider of any group. */
        usable: provider => { const p = rowOf(provider); return Boolean(p?.live && p.configured); }
    };
    render();
    load();
})();

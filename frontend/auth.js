// MANTIS Multi-User Authentication & Personal API Key Manager
(function () {
    let currentUser = null;
    let authInitialized = false;
    // TS-03: Browser sessions use HttpOnly mantis_session cookie; clear any obsolete stored tokens.
    try { localStorage.removeItem('mantis_token'); sessionStorage.removeItem('mantis_token'); } catch (_) {}
    const esc = (v) => window.MantisUtils?.escapeHtml
        ? window.MantisUtils.escapeHtml(v)
        : String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

    // Mapping between backend provider keys and localStorage keys
    const PROVIDER_KEY_MAP = {
        'virustotal': 'ioc_vt_key',
        'otx': 'ioc_otx_key',
        'abuseipdb': 'ioc_abuseipdb_key',
        'threatcluster': 'ioc_threatcluster_key',
        'netapi': 'ioc_netapi_key',
        'x_official': 'ioc_x_official_key',
        'shodan': 'ioc_shodan_key',
        'censys': 'ioc_censys_key',
        'greynoise': 'ioc_greynoise_key',
        'urlscan': 'ioc_urlscan_key',
        'fofa': 'ioc_fofa_key',
        'zoomeye': 'ioc_zoomeye_key',
        'validin': 'ioc_validin_key',
        'netlas': 'ioc_netlas_key',
        'etugen': 'ioc_etugen_key',
        'pulsedive': 'ioc_pulsedive_key',
        'silentpush': 'ioc_silentpush_key',
        'driftnet': 'ioc_driftnet_key',
        'triage': 'ioc_triage_key',
        'hybrid_analysis': 'ioc_ha_key',
        'malshare': 'ioc_malshare_key',
        'ransomware_live': 'ioc_rwlive_key',
        'threatbook': 'ioc_threatbook_key',
        'github': 'ioc_github_key',
        'twitter': 'ioc_twitter_key',
        'leaklookup': 'ioc_leaklookup_key',
        'leakix': 'ioc_leakix_key',
        'phishstats': 'ioc_phishstats_key',
        'nvd': 'ioc_nvd_key',
        'vulncheck': 'ioc_vulncheck_key',
        'dnsdumpster': 'ioc_dnsdumpster_key',
        'misp_key': 'ioc_misp_key',
        'misp_url': 'ioc_misp_url'
    };

    function syncUserRoleUI() {
        const usersNavBtn = document.getElementById('settings-nav-users');
        const deployNavBtn = document.getElementById('settings-nav-deployment') || document.querySelector('[data-settings-section="deployment"]');
        const toolsNavBtn = document.getElementById('settings-nav-analysis-tools');

        const isWorkstation = (currentUser && currentUser.mode === 'workstation') ||
                              (currentUser && currentUser.id === 'workstation_user') ||
                              (window.MANTIS_DEPLOYMENT && window.MANTIS_DEPLOYMENT.mode === 'workstation') ||
                              document.body.classList.contains('mantis-workstation-mode');

        const isServerAdmin = !isWorkstation && !!(currentUser && currentUser.role === 'admin');

        // Workstation mode: hide both Users & Team and Deployment Mode
        if (usersNavBtn) {
            usersNavBtn.style.display = isServerAdmin ? '' : 'none';
        }
        if (deployNavBtn) {
            deployNavBtn.style.display = isWorkstation ? 'none' : '';
        }
        // Analysis Tools installs software: admin only (workstation user is always admin).
        if (toolsNavBtn) {
            toolsNavBtn.style.display = (isWorkstation || isServerAdmin) ? '' : 'none';
        }

        if (document.body) {
            document.body.classList.toggle('mantis-workstation-mode', isWorkstation);
            document.body.classList.toggle('mantis-server-mode', !isWorkstation);
            document.body.classList.toggle('mantis-user-admin', isServerAdmin);
            document.body.classList.toggle('mantis-user-analyst', !isServerAdmin && !isWorkstation);
        }

        if (isServerAdmin) {
            if (document.getElementById('settings-section-users')?.classList.contains('active')) refreshUsers();
        } else {
            const usersPanel = document.getElementById('settings-section-users');
            const deployPanel = document.getElementById('settings-section-deployment');
            if ((usersPanel && usersPanel.classList.contains('active')) ||
                (isWorkstation && deployPanel && deployPanel.classList.contains('active'))) {
                if (typeof window.openSettingsSection === 'function') {
                    window.openSettingsSection('api');
                }
            }
        }
    }

    /**
     * A browser keeps its provider keys in one storage for everybody who uses it. On a Team Server the keys belong to the account that
     * entered them: when another person signs in, they are set aside and come back only for their owner. A workstation has one owner, "local".
     * Returns true when the keys changed, so the page has to load again without the old values in its fields.
     */
    const OWNED = /^ioc_(\w+_key|misp_url|misp_verify_ssl|x_provider|github_repos)$/;
    function bindBrowserKeys() {
        const user = currentUser.id === 'workstation_user' ? 'local' : `user:${currentUser.id}`, owner = localStorage.getItem('mantis_keys_owner') || 'local';
        if (user === owner) return false;
        const names = Object.keys(localStorage).filter(name => OWNED.test(name)), read = id => JSON.parse(localStorage.getItem(`mantis_keys_of_${id}`) || '{}'), own = read(user);
        if (names.length) localStorage.setItem(`mantis_keys_of_${owner}`, JSON.stringify(Object.fromEntries(names.map(name => [name, localStorage.getItem(name)]))));
        names.forEach(name => localStorage.removeItem(name));
        Object.entries(own).forEach(([name, value]) => { if (OWNED.test(name)) localStorage.setItem(name, value); });
        localStorage.removeItem(`mantis_keys_of_${user}`);
        localStorage.setItem('mantis_keys_owner', user);
        return names.length > 0 || Object.keys(own).length > 0;
    }

    /** Pages with private results empty themselves when another person signs in without a reload. */
    let announced = null;
    function announceUser() {
        if (announced !== null && announced !== currentUser?.id) document.dispatchEvent(new CustomEvent('mantis:user-changed'));
        announced = currentUser?.id ?? null;
        if (currentUser) document.dispatchEvent(new CustomEvent('mantis:user-ready'));
    }

    async function syncServerPreferences() {
        if (!currentUser || currentUser.id === 'workstation_user') return;
        try {
            const res = await fetch('/api/user/preferences/github_repos');
            if (!res.ok) return;
            const data = await res.json();
            if (data.stored && typeof data.value === 'string') {
                localStorage.setItem('ioc_github_repos', data.value);
                const el = document.getElementById('github-repos');
                if (el) { el.value = data.value; el.dispatchEvent(new Event('input', { bubbles: true })); }
            }
        } catch (err) {
            console.warn('[Auth] Error syncing user preferences:', err);
        }
    }

    async function checkAuth() {
        try {
            const res = await fetch('/api/auth/me');
            if (res.status === 401) {
                // Server mode and unauthenticated
                currentUser = null;
                syncUserRoleUI();
                showLoginModal();
                return null;
            }
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();
            currentUser = data.user;
            if (currentUser.id !== 'workstation_user') markSession(true);
            if (bindBrowserKeys()) { window.location.reload(); return null; }
            announceUser();
            hideLoginModal();
            renderAccountMenu();
            syncUserRoleUI();
            window.DeploymentMode?.fetch?.();
            await syncUserApiKeys();
            await syncServerPreferences();
            return currentUser;
        } catch (err) {
            console.warn('[Auth] Error checking authentication:', err);
            if (!currentUser) showLoginModal('offline');  // otherwise the page would stay empty without a reason
            return null;
        }
    }

    async function login(username, password) {
        let res, data;
        try {
            res = await (originalFetch || window.fetch)('/api/auth/login', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username, password })
            });
            data = await res.json().catch(() => ({}));
        } catch (err) {
            loginNote('error', NO_SERVER);
            throw err;
        }
        if (!res.ok) {
            const wrongDetails = res.status === 401;
            const text = wrongDetails ? 'The username or password is not correct.' : res.status === 429 && data.detail ? data.detail : res.status >= 500 ? NO_SERVER : 'The server refused this sign-in. Reload the page and try again.';
            loginNote('error', text);
            throw Object.assign(new Error(text), { wrongDetails });
        }

        // TS-03: Rely on HttpOnly cookie; never persist session tokens in browser storage.
        currentUser = data.user;
        markSession(true);
        if (bindBrowserKeys()) { window.location.reload(); return data; }
        announceUser();
        hideLoginModal();
        renderAccountMenu();
        syncUserRoleUI();
        window.DeploymentMode?.fetch?.();
        await syncUserApiKeys();
        await syncServerPreferences();
        window.showNotification?.(`Signed in as ${currentUser.username}.`, 'success');
        return data;
    }

    async function logout() {
        const name = currentUser?.username || null;
        try {
            const res = await (originalFetch || window.fetch)('/api/auth/logout', { method: 'POST', credentials: 'same-origin' });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
        } catch (_) {
            // Reloading now would show the signed-in page again, so say what happened.
            window.showNotification?.('You are still signed in. The server did not answer. Try again.', 'error');
            return;
        }
        window.MantisStudio?.clearUserDrafts?.(name);
        markSession(false);
        currentUser = null;
        syncUserRoleUI();
        window.location.reload();
    }

    async function syncUserApiKeys() {
        if (!currentUser) return;
        try {
            const res = await fetch('/api/user/keys');
            if (!res.ok) return;
            const data = await res.json();
            window.MantisApiKeysUI?.setAccountKeys(data, currentUser.id !== 'workstation_user');

            // Update user indicators in settings (only show vault notice in Team Server mode)
            const userBanner = document.getElementById('settings-user-key-banner');
            if (userBanner) {
                if (isServerMode && currentUser && currentUser.id !== 'workstation_user') {
                    userBanner.innerHTML = `
                        <div class="st-vault-note">
                            <span class="material-symbols-outlined" aria-hidden="true">security</span>
                            <span>Signed in as <strong>${esc(currentUser.username)}</strong> (${esc(roleName(currentUser.role))}) · Personal API keys are encrypted with AES-256-GCM in your server vault.</span>
                        </div>
                        ${localStorage.getItem('mantis_keys_of_local') ? `<div class="st-vault-note">
                            <span class="material-symbols-outlined" aria-hidden="true">info</span>
                            <span>This browser holds keys that were saved without an account. MANTIS does not use them on a Team Server. Enter your own keys again.</span>
                        </div>` : ''}
                    `;
                } else {
                    userBanner.innerHTML = '';
                }
            }
        } catch (err) {
            console.warn('[Auth] Error fetching user keys:', err);
        }
    }

    async function savePersonalKey(provider, rawKey) {
        if (!currentUser) return;
        try {
            const res = await fetch('/api/user/keys', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ provider, key: rawKey })
            });
            if (!res.ok) throw new Error('Failed to save key');
            syncUserApiKeys();

            // Also keep in localStorage for seamless client-side query building
            const localKey = PROVIDER_KEY_MAP[provider.toLowerCase()];
            if (localKey) {
                if (rawKey) {
                    localStorage.setItem(localKey, rawKey);
                } else {
                    localStorage.removeItem(localKey);
                }
            }
        } catch (err) {
            console.warn(`[Auth] Could not save personal key for ${provider}:`, err);
        }
    }

    // ---- Sign-in page ----
    const ROLES = { admin: 'Administrator', analyst: 'Analyst' };
    const roleName = role => ROLES[role] || role;
    const MIN_PASSWORD = 8;
    const symbol = name => `<span class="material-symbols-outlined" aria-hidden="true">${name}</span>`;

    /** A password field with a button that shows what was typed. The button is bound once for the whole page. */
    const passwordInput = (attributes, cls = 'hd-input') => `<span class="pw-field"><input type="password" class="${cls}" ${attributes}><button type="button" class="pw-toggle" data-pw-toggle aria-pressed="false" aria-label="Show password" title="Show password">${symbol('visibility')}</button></span>`;
    document.addEventListener('click', event => {
        const toggle = event.target.closest?.('[data-pw-toggle]');
        if (!toggle) return;
        const input = toggle.previousElementSibling, show = input.type === 'password', label = show ? 'Hide password' : 'Show password';
        input.type = show ? 'text' : 'password';
        toggle.setAttribute('aria-pressed', String(show));
        toggle.setAttribute('aria-label', label);
        toggle.title = label;
        toggle.firstElementChild.textContent = show ? 'visibility_off' : 'visibility';
        input.focus();
    });

    // This browser had a session. Without the mark, a visitor who never signed in would read that a session ended.
    const HAD_SESSION = 'mantis_signed_in';
    const hadSession = () => { try { return localStorage.getItem(HAD_SESSION) === '1'; } catch (_) { return false; } };
    const markSession = on => { try { if (on) localStorage.setItem(HAD_SESSION, '1'); else localStorage.removeItem(HAD_SESSION); } catch (_) { /* private window */ } };

    const LOGIN_NOTES = {
        expired: ['info', 'Your session has ended. Sign in again to continue.'],
        offline: ['error', 'The MANTIS server cannot be reached. Check that it is running and that you are connected to its network.'],
    };
    const NO_SERVER = 'The MANTIS server cannot be reached. Your details were not checked. Try again in a moment.';

    function loginNote(kind, text) {
        const box = document.getElementById('login-modal-error');
        if (!box) return;
        box.hidden = !text;
        box.className = `login-note is-${kind}`;
        box.innerHTML = text ? `${symbol(kind === 'error' ? 'error' : 'info')}<span>${esc(text)}</span>` : '';
    }

    function loginBusy(on) {
        const button = document.getElementById('login-submit-btn');
        if (!button) return;
        button.disabled = on;
        button.setAttribute('aria-busy', String(on));
        button.innerHTML = on ? `<span class="material-symbols-outlined ms-spin" aria-hidden="true">progress_activity</span> Signing In` : 'Sign In';
    }

    function initLoginForm() {
        const form = document.getElementById('mantis-login-form');
        if (!form || form.dataset.bound) return;
        form.dataset.bound = 'true';
        form.addEventListener('submit', async event => {
            event.preventDefault();
            const name = document.getElementById('login-username'), password = document.getElementById('login-password');
            [name, password].forEach(input => input.removeAttribute('aria-invalid'));
            const missing = [name, password].find(input => !input.value.trim());
            if (missing) {
                loginNote('error', missing === name ? 'Enter your username.' : 'Enter your password.');
                missing.setAttribute('aria-invalid', 'true');
                return missing.focus();
            }
            loginBusy(true);
            loginNote('info', '');
            try {
                await login(name.value.trim(), password.value);
            } catch (error) {
                if (error.wrongDetails) {
                    [name, password].forEach(input => input.setAttribute('aria-invalid', 'true'));
                    password.value = '';
                    password.focus();
                }
            } finally { loginBusy(false); }
        });
        document.getElementById('login-retry').addEventListener('click', async event => {
            event.currentTarget.disabled = true;
            await checkAuth();
            document.getElementById('login-retry').disabled = false;
        });
    }

    /** `state`: normal, expired or offline. The page behind stays as it is and cannot be reached meanwhile. */
    function showLoginModal(state = hadSession() ? 'expired' : 'normal') {
        const modal = document.getElementById('mantis-login-overlay');
        if (!modal.firstElementChild) {
            modal.innerHTML = `
                <main class="login-card" role="dialog" aria-modal="true" aria-labelledby="login-title">
                    <header class="login-header">
                        <img src="android-chrome-192x192.png" alt="" width="44" height="44">
                        <h2 id="login-title">MANTIS</h2>
                        <p>Sign in to the Team Server</p>
                    </header>
                    <div id="login-modal-error" class="login-note" role="alert" hidden></div>
                    <button type="button" class="login-submit" id="login-retry" hidden>Try Again</button>
                    <form id="mantis-login-form" class="login-form" novalidate>
                        <label class="login-field" for="login-username">Username</label>
                        <input type="text" id="login-username" class="login-input" autocomplete="username" autocapitalize="none" spellcheck="false">
                        <label class="login-field" for="login-password">Password</label>
                        ${passwordInput('id="login-password" autocomplete="current-password"', 'login-input')}
                        <button type="submit" class="login-submit" id="login-submit-btn">Sign In</button>
                    </form>
                    <details class="login-help">
                        <summary>First sign-in or lost password</summary>
                        <p><strong>Team members</strong> get their account and a new password from an administrator.</p>
                        <p><strong>Administrators:</strong> until you choose your own password, MANTIS shows a generated one in its console window on the server. If you lost yours, run this in the MANTIS folder on the server:</p>
                        <code>python backend/auth_service.py --reset-admin</code>
                    </details>
                </main>`;
        }
        initLoginForm();
        const offline = state === 'offline';
        if (!modal.hidden && !offline && modal.dataset.state === state) return;  // several requests can end at the same moment
        modal.dataset.state = state;
        modal.hidden = false;
        document.body.classList.add('mantis-signed-out');
        [...document.body.children].forEach(el => { if (el !== modal && !el.inert && !/^(SCRIPT|STYLE|TEMPLATE)$/.test(el.tagName)) { el.inert = true; el.dataset.loginInert = ''; } });
        document.getElementById('mantis-login-form').hidden = offline;
        document.getElementById('login-retry').hidden = !offline;
        modal.querySelector('.login-help').hidden = offline;
        loginNote(...(LOGIN_NOTES[state] || ['info', '']));
        const name = document.getElementById('login-username');
        if (offline) document.getElementById('login-retry').focus();
        else if (name.value) document.getElementById('login-password').focus();
        else name.focus();
    }

    function hideLoginModal() {
        const modal = document.getElementById('mantis-login-overlay');
        document.body.classList.remove('mantis-signed-out');
        document.querySelectorAll('[data-login-inert]').forEach(el => { el.inert = false; delete el.dataset.loginInert; });
        modal.hidden = true;
        if (modal.firstElementChild) document.getElementById('login-password').value = '';
        loginNote('info', '');
    }

    // ---- Account menu at the bottom of the sidebar ----
    function renderAccountMenu() {
        const nav = document.getElementById('top-nav');
        if (!nav) return;
        let wrap = document.getElementById('top-nav-user-wrap');
        if (!wrap) {
            wrap = document.createElement('div');
            wrap.id = 'top-nav-user-wrap';
            wrap.className = 'top-nav-user-wrap';
            nav.appendChild(wrap);
            wrap.addEventListener('click', event => {
                const what = event.target.closest('[data-account]')?.dataset.account;
                if (what === 'profile') openAccount();
                else if (what === 'password') openPassword();
                else if (what === 'users') window.openSettingsSection?.('users');
                else if (what === 'logout') signOut();
            });
        }
        wrap.hidden = !currentUser || currentUser.mode === 'workstation' || currentUser.id === 'workstation_user';
        if (wrap.hidden) { wrap.innerHTML = ''; return; }
        const name = esc(currentUser.username), role = esc(roleName(currentUser.role));
        const item = (action, icon, text) => `<button type="button" data-account="${action}">${symbol(icon)} ${text}</button>`;
        wrap.innerHTML = `<details class="hd-menu account-menu">
            <summary class="account-button" data-tooltip="${name}, ${role}" aria-label="Account menu of ${name}, ${role}">${symbol('account_circle')}<span class="account-who"><strong>${name}</strong><small>${role}</small></span><span class="material-symbols-outlined account-more" aria-hidden="true">more_vert</span></summary>
            <div class="hd-menu-items"><p class="account-menu-who"><strong>${name}</strong><small>${role}</small></p>
                ${item('profile', 'person', 'My Account')}${item('password', 'key', 'Change Password')}${currentUser.role === 'admin' ? item('users', 'group', 'Users &amp; Team') : ''}
                <hr>${item('logout', 'logout', 'Sign Out')}</div></details>`;
    }

    async function signOut() {
        if (await window.mantisConfirm({ title: 'Sign out?', message: 'Drafts of the visualization tools that you did not save are removed from this browser. Analyses on the server continue.', confirmText: 'Sign Out', icon: 'logout' })) logout();
    }

    function openAccount() {
        const { openModal, formatDate } = window.MantisUtils, user = currentUser;
        const facts = [['Username', user.username], ['Role', roleName(user.role)], ['Created', formatDate(user.created_at) || 'Unknown'], ['Last sign-in', formatDate(user.last_login) || 'Unknown']];
        const modal = openModal({
            title: 'My Account',
            body: `<dl class="account-facts">${facts.map(([label, value]) => `<dt>${label}</dt><dd>${esc(value)}</dd>`).join('')}</dl>
                <p class="hd-muted">${user.role === 'admin' ? 'You can manage accounts, the shared storage and the analysis tools.' : 'An administrator manages your role.'} Your API keys belong to this account only.</p>`,
            footer: '<button type="button" class="sigma-btn-secondary" data-account-keys>API Keys</button><button type="button" class="sigma-btn-secondary" data-account-password>Change Password</button>',
        });
        modal.querySelector('[data-account-keys]').addEventListener('click', () => { modal.mantisClose(true); window.openSettingsSection?.('api'); });
        modal.querySelector('[data-account-password]').addEventListener('click', openPassword);
    }

    // ---- Dialogs for accounts ----
    async function sendJson(url, method, body) {
        let response;
        try { response = await fetch(url, { method, headers: { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) }); } catch (_) { throw new Error('The MANTIS server cannot be reached. Nothing was changed.'); }
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : response.status === 422 ? 'The server did not accept these values.' : `The server answered with an error (${response.status}).`);
        return data;
    }

    /** A dialog with one form. `check` returns the text of a problem, `send` does the work, and `done` is the notification. */
    function formDialog({ title, body, submit, check, send, done }) {
        const id = `account-form-${Date.now()}`;
        const modal = window.MantisUtils.openModal({
            title,
            body: `<form id="${id}" class="cm-form" novalidate>${body}<p class="hd-alert error account-problem" role="alert" hidden></p></form>`,
            footer: `<button type="button" class="sigma-btn-secondary" data-modal-close>Cancel</button><button type="submit" form="${id}" class="sigma-btn-primary">${submit}</button>`,
        });
        const form = modal.querySelector('form'), box = modal.querySelector('.account-problem'), button = modal.querySelector('[type="submit"]');
        const problem = text => { box.textContent = text; box.hidden = !text; };
        form.addEventListener('submit', async event => {
            event.preventDefault();
            const values = Object.fromEntries(new FormData(form)), found = check(values);
            problem(found?.text || '');
            if (found) return form.elements[found.field]?.focus();
            button.disabled = true;
            try {
                await send(values);
                modal.mantisClose(true);
                window.showNotification(done(values), 'success');
            } catch (error) { problem(error.message); button.disabled = false; }
        });
        return modal;
    }
    const passwordField = (name, label, hint, autocomplete, focus = false) => `<div class="cm-field"><label class="cm-label" for="account-${name}">${label}${hint ? ` <small>${hint}</small>` : ''}</label>${passwordInput(`id="account-${name}" name="${name}" autocomplete="${autocomplete}"${focus ? ' autofocus' : ''}`)}</div>`;
    const NEW_PASSWORD_HINT = `At least ${MIN_PASSWORD} characters`;
    const tooShort = (value, field) => value.length < MIN_PASSWORD ? { field, text: `The password needs at least ${MIN_PASSWORD} characters.` } : null;

    function openPassword() {
        formDialog({
            title: 'Change Password', submit: 'Change Password',
            body: `<input type="text" autocomplete="username" value="${esc(currentUser.username)}" hidden>${passwordField('current', 'Current password', '', 'current-password', true)}${passwordField('next', 'New password', NEW_PASSWORD_HINT, 'new-password')}${passwordField('again', 'Repeat the new password', '', 'new-password')}
                <p class="hd-muted">You stay signed in here. Your sessions in other browsers end.</p>`,
            check: v => !v.current ? { field: 'current', text: 'Enter your current password.' } : tooShort(v.next, 'next') || (v.next !== v.again ? { field: 'again', text: 'The new passwords are not the same.' } : v.next === v.current ? { field: 'next', text: 'Choose a password that differs from the current one.' } : null),
            send: v => sendJson('/api/auth/password', 'POST', { current_password: v.current, new_password: v.next }),
            done: () => 'Your password was changed.',
        });
    }

    // ---- Settings, Users & Team ----
    const team = { users: null, error: '', query: '', role: '', status: '' };
    const teamMount = () => document.getElementById('settings-users-mount');
    const isTeamAdmin = () => !!currentUser && currentUser.role === 'admin' && currentUser.id !== 'workstation_user' && currentUser.mode !== 'workstation';

    async function refreshUsers() {
        const mount = teamMount();
        if (!mount) return;
        if (!isTeamAdmin()) { mount.innerHTML = ''; team.users = null; return; }
        if (!mount.firstElementChild) drawUsersPage(mount);
        try {
            team.users = (await sendJson('/api/auth/users', 'GET')).users || [];
            team.error = '';
        } catch (error) { team.error = error.message; }
        drawUsers();
    }

    function drawUsersPage(mount) {
        const { icon } = window.MantisUtils;
        const select = (name, label, options) => `<select class="sigma-filter-select" data-team="${name}" aria-label="${label}">${options.map(([value, text]) => `<option value="${value}">${text}</option>`).join('')}</select>`;
        mount.innerHTML = `${window.MantisPageHeader.render({ settingsSection: 'users', title: 'Users & Team', actionsHtml: `<button type="button" class="sigma-btn-primary" data-team-act="add">${icon('person_add')} Add User</button>` })}
            <div class="tgm-toolbar"><div class="sigma-search-wrap">${icon('search')}<input type="text" class="sigma-search-input" data-team="query" placeholder="Search by username" aria-label="Search by username"></div>
                ${select('role', 'Role', [['', 'All roles'], ['admin', 'Administrators'], ['analyst', 'Analysts']])}${select('status', 'Status', [['', 'Any status'], ['active', 'Active'], ['disabled', 'Disabled']])}<span class="hd-muted" data-team-count role="status"></span></div>
            <div data-team-list></div>`;
        if (mount.dataset.bound) return;
        mount.dataset.bound = 'true';
        mount.addEventListener('input', event => { const field = event.target.dataset?.team; if (field) { team[field] = event.target.value; drawUsers(); } });
        mount.addEventListener('click', event => {
            const el = event.target.closest('[data-team-act]');
            if (!el) return;
            const user = team.users?.find(row => row.id === el.closest('[data-user]')?.dataset.user), act = el.dataset.teamAct;
            if (act === 'add') addUser();
            else if (act === 'reload') refreshUsers();
            else if (act === 'mine') openPassword();
            else if (act === 'clear') { Object.assign(team, { query: '', role: '', status: '' }); mount.querySelectorAll('[data-team]').forEach(field => { field.value = ''; }); drawUsers(); }
            else if (user) ({ reset: resetPassword, active: setActive, delete: deleteUser })[act]?.(user);
        });
    }

    function drawUsers() {
        const mount = teamMount(), box = mount?.querySelector('[data-team-list]');
        if (!box) return;
        const { stateHtml, menuHtml, formatDate, icon } = window.MantisUtils, count = mount.querySelector('[data-team-count]');
        const again = '<button type="button" class="sigma-btn-secondary" data-team-act="reload">Try Again</button>';
        if (!team.users) { count.textContent = ''; box.innerHTML = team.error ? stateHtml('error', 'The accounts could not be loaded', team.error, again) : stateHtml('loading', 'Loading accounts'); return; }
        const active = user => !!user.is_active, query = team.query.trim().toLowerCase();
        const rows = team.users.filter(user => user.username.toLowerCase().includes(query) && (!team.role || user.role === team.role) && (!team.status || (team.status === 'active') === active(user)));
        count.textContent = rows.length === team.users.length ? `${rows.length} ${rows.length === 1 ? 'account' : 'accounts'}` : `${rows.length} of ${team.users.length} accounts`;
        const menu = user => {
            const item = (act, symbolName, text, cls = '') => `<button type="button" data-team-act="${act}" ${cls ? `class="${cls}"` : ''}>${icon(symbolName)} ${text}</button>`;
            return menuHtml(user.id === currentUser.id ? item('mine', 'key', 'Change Password')
                : `${item('reset', 'key', 'Reset Password')}${active(user) ? item('active', 'block', 'Disable Account') : item('active', 'check_circle', 'Enable Account')}${item('delete', 'delete', 'Delete Account', 'danger')}`, `Actions for ${user.username}`);
        };
        box.innerHTML = `${team.error ? `<p class="hd-alert error" role="alert">The list may be old. ${esc(team.error)}</p>` : ''}${rows.length ? `<div class="hd-table-wrap"><table class="hd-table team-table"><thead><tr><th>Username</th><th>Role</th><th>Status</th><th>Created</th><th>Last sign-in</th><th><span class="account-hidden">Actions</span></th></tr></thead><tbody>
            ${rows.map(user => `<tr data-user="${esc(user.id)}"><td><strong>${esc(user.username)}</strong>${user.id === currentUser.id ? ' <span class="hd-muted">You</span>' : ''}</td><td>${esc(roleName(user.role))}</td>
                <td><span class="team-status ${active(user) ? 'is-active' : ''}">${active(user) ? 'Active' : 'Disabled'}</span></td><td>${esc(formatDate(user.created_at))}</td><td>${esc(formatDate(user.last_login)) || '<span class="hd-muted">Never</span>'}</td><td><div class="sgm-row-actions">${menu(user)}</div></td></tr>`).join('')}</tbody></table></div>`
            : stateHtml('search', 'No account matches', '', '<button type="button" class="sigma-btn-secondary" data-team-act="clear">Clear Filters</button>')}`;
    }

    function addUser() {
        formDialog({
            title: 'Add User', submit: 'Add User',
            body: `<div class="cm-field"><label class="cm-label" for="account-username">Username <small>3 to 64 characters: letters, numbers, dot, dash or underscore</small></label><input type="text" class="hd-input" id="account-username" name="username" autocomplete="off" autocapitalize="none" spellcheck="false" autofocus></div>
                ${passwordField('password', 'First password', NEW_PASSWORD_HINT, 'new-password')}
                <div class="cm-field"><label class="cm-label" for="account-role">Role</label><select class="hd-input" id="account-role" name="role"><option value="analyst">Analyst: uses MANTIS with own API keys</option><option value="admin">Administrator: also manages users, storage and tools</option></select></div>
                <p class="hd-muted">Give the password to the person yourself. They can change it in the account menu.</p>`,
            check: v => !/^[a-z0-9._-]{3,64}$/i.test(v.username.trim()) ? { field: 'username', text: 'Use 3 to 64 letters, numbers, dots, dashes or underscores for the username.' } : tooShort(v.password, 'password'),
            send: async v => { await sendJson('/api/auth/users', 'POST', { username: v.username.trim(), password: v.password, role: v.role }); refreshUsers(); },
            done: v => `The account ${v.username.trim().toLowerCase()} was created.`,
        });
    }

    function resetPassword(user) {
        formDialog({
            title: 'Reset Password', submit: 'Reset Password',
            body: `${passwordField('password', `New password for ${esc(user.username)}`, NEW_PASSWORD_HINT, 'new-password', true)}<p class="hd-muted">All sessions of this account end. Give the new password to the person yourself.</p>`,
            check: v => tooShort(v.password, 'password'),
            send: v => sendJson(`/api/auth/users/${encodeURIComponent(user.id)}/password`, 'POST', { new_password: v.password }),
            done: () => `The password of ${user.username} was reset.`,
        });
    }

    /** Confirms, sends and reports. The list is read again in both cases, because another administrator may have changed it. */
    async function changeUser(dialog, send, done) {
        if (!await window.mantisConfirm(dialog)) return;
        try { await send(); window.showNotification(done, 'success'); } catch (error) { window.showNotification(error.message, 'error'); }
        refreshUsers();
    }
    const setActive = user => changeUser(user.is_active
        ? { title: `Disable ${user.username}?`, message: 'The person is signed out at once and cannot sign in. Cases, analyses and other work stay. You can enable the account again.', confirmText: 'Disable Account', danger: true, icon: 'block' }
        : { title: `Enable ${user.username}?`, message: 'The person can sign in again with the same password.', confirmText: 'Enable Account', icon: 'check_circle' },
    () => sendJson(`/api/auth/users/${encodeURIComponent(user.id)}/active`, 'PATCH', { is_active: !user.is_active }), `The account ${user.username} was ${user.is_active ? 'disabled' : 'enabled'}.`);
    const deleteUser = user => changeUser({ title: `Delete ${user.username}?`, message: 'This removes the account and its saved API keys and cannot be undone. Cases and analyses stay, but nobody can sign in as their owner. Disable the account instead if the person may return.', confirmText: 'Delete Account', danger: true, icon: 'delete' },
        () => sendJson(`/api/auth/users/${encodeURIComponent(user.id)}`, 'DELETE'), `The account ${user.username} was deleted.`);

    // Intercept fetch calls to enforce same-origin HttpOnly cookie auth and 401 handling in server mode (TS-03)
    const originalFetch = window.fetch;
    let checking = null; // one question for several refused requests
    window.fetch = async function (resource, init = {}) {
        const options = { ...init };
        if (!options.credentials) {
            options.credentials = 'same-origin';
        }

        const response = await originalFetch.call(this, resource, options);

        if (response.status === 401 && window.isServerMode?.()) {
            const url = typeof resource === 'string' ? resource : (resource?.url || '');
            // A provider that rejects its key also answers 401. Only a session that MANTIS itself no longer knows leads to the sign-in page.
            if (!url.includes('/api/auth/')) {
                checking ||= originalFetch.call(window, '/api/auth/me', { credentials: 'same-origin' }).then(r => r.status === 401, () => false).finally(() => { checking = null; });
                if (!await checking) return response;
            }
            if (!url.includes('/api/auth/login')) {
                currentUser = null;
                showLoginModal();
            }
        }
        return response;
    };

    // Auto-hook TI provider API key inputs (excludes AI provider inputs, which manage encrypted storage explicitly)
    function hookApiKeyInputs() {
        // Every key field ends in "-key". The search field "ioc-input" is none, and its value must never be saved as a key.
        document.querySelectorAll('input[id$="-key"]').forEach(input => {
            if (input.id === 'ai-key' || input.dataset.mantisAiKey === 'true' || input.id.startsWith('bl-')) return;
            input.addEventListener('change', (e) => {
                const val = e.target.value.trim();
                let prov = e.target.id.replace(/-key$/, '').replace(/^ioc-/, '');
                savePersonalKey(prov, val);
            });
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => {
            checkAuth();
            hookApiKeyInputs();
        });
    } else {
        checkAuth();
        hookApiKeyInputs();
    }

    window.MantisAuth = {
        checkAuth,
        login,
        logout,
        savePersonalKey,
        getUser: () => currentUser,
        isAdmin: () => !!(currentUser && (currentUser.role === 'admin' || currentUser.id === 'workstation_user')),
        isServerMode: () => !!(window.isServerMode?.() || (currentUser && currentUser.id !== 'workstation_user' && currentUser.mode !== 'workstation')),
        syncUserRoleUI,
        refreshUsers,
        sessionEnded: () => { currentUser = null; showLoginModal(); }
    };
})();

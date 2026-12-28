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
            renderUserManagementInSettings();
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
            if (bindBrowserKeys()) { window.location.reload(); return null; }
            announceUser();
            hideLoginModal();
            renderUserNavPill();
            syncUserRoleUI();
            window.DeploymentMode?.fetch?.();
            await syncUserApiKeys();
            await syncServerPreferences();
            return currentUser;
        } catch (err) {
            console.warn('[Auth] Error checking authentication:', err);
            return null;
        }
    }

    async function login(username, password) {
        const errorEl = document.getElementById('login-modal-error');
        if (errorEl) { errorEl.style.display = 'none'; errorEl.textContent = ''; }

        try {
            const res = await (originalFetch || window.fetch)('/api/auth/login', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username, password })
            });

            const data = await res.json();
            if (!res.ok) {
                throw new Error(data.detail || 'Login failed.');
            }

            // TS-03: Rely on HttpOnly cookie; never persist session tokens in browser storage.
            try { localStorage.removeItem('mantis_token'); sessionStorage.removeItem('mantis_token'); } catch (_) {}

            currentUser = data.user;
            if (bindBrowserKeys()) { window.location.reload(); return data; }
            announceUser();
            hideLoginModal();
            renderUserNavPill();
            syncUserRoleUI();
            window.DeploymentMode?.fetch?.();
            await syncUserApiKeys();
            await syncServerPreferences();

            if (typeof window.showToast === 'function') {
                window.showToast(`Logged in as ${currentUser.username} (${currentUser.role}).`, false);
            }
            return data;
        } catch (err) {
            if (errorEl) {
                errorEl.textContent = err.message || 'Login failed. Please check credentials.';
                errorEl.style.display = 'block';
            }
            throw err;
        }
    }

    async function logout() {
        const loggedOutUsername = currentUser && currentUser.username ? currentUser.username : null;
        try {
            await (originalFetch || window.fetch)('/api/auth/logout', { method: 'POST', credentials: 'same-origin' });
        } catch (e) {
            // ignore
        }
        if (window.MantisStudio && typeof window.MantisStudio.clearUserDrafts === 'function') {
            window.MantisStudio.clearUserDrafts(loggedOutUsername);
        }
        try { localStorage.removeItem('mantis_token'); sessionStorage.removeItem('mantis_token'); } catch (_) {}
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
                            <span>Signed in as <strong>${esc(currentUser.username)}</strong> (${esc(currentUser.role)}) · Personal API keys are encrypted with AES-256-GCM in your server vault.</span>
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

    function renderUserNavPill() {
        const topNav = document.getElementById('top-nav');
        if (!topNav) return;

        let wrap = document.getElementById('top-nav-user-wrap');
        if (!wrap) {
            wrap = document.createElement('div');
            wrap.id = 'top-nav-user-wrap';
            wrap.className = 'top-nav-user-wrap';
            topNav.appendChild(wrap);
        }

        const isWorkstation = !currentUser || currentUser.mode === 'workstation' || currentUser.id === 'workstation_user';
        if (isWorkstation) {
            // In Workstation Mode (single analyst), keep the collapsed icon rail clean and uncluttered
            wrap.innerHTML = '';
            wrap.style.display = 'none';
            return;
        }

        // Team Server Mode: render rail-compatible user badge
        wrap.style.display = 'flex';
        wrap.innerHTML = `
            <div class="top-nav-user-item" title="Logged in as ${esc(currentUser.username)} (${esc(currentUser.role)})">
                <span class="material-symbols-outlined user-nav-icon" aria-hidden="true">account_circle</span>
                <div class="user-nav-details">
                    <span class="user-nav-name">${esc(currentUser.username)}</span>
                    <span class="user-role-badge">${esc(currentUser.role)}</span>
                </div>
                <button type="button" class="user-logout-btn" id="btn-top-logout" title="Log out">
                    <span class="material-symbols-outlined" aria-hidden="true">logout</span>
                </button>
            </div>
        `;
        wrap.querySelector('#btn-top-logout')?.addEventListener('click', async (e) => {
            e.stopPropagation();
            let confirmed = false;
            if (window.mantisConfirm) {
                confirmed = await window.mantisConfirm({
                    title: 'Confirm Logout',
                    message: 'Are you sure you want to log out from this MANTIS session?',
                    confirmText: 'Log Out',
                    danger: false,
                    icon: 'logout'
                });
            } else {
                confirmed = confirm('Log out from MANTIS?');
            }
            if (confirmed) logout();
        });

        // Clicking the user profile item opens Users & Team for admin, or API keys for analyst
        wrap.querySelector('.top-nav-user-item')?.addEventListener('click', (e) => {
            if (e.target.closest('#btn-top-logout')) return;
            const isAdmin = !!(currentUser && (currentUser.role === 'admin' || currentUser.id === 'workstation_user'));
            if (typeof window.openSettingsSection === 'function') {
                window.openSettingsSection(isAdmin ? 'users' : 'api');
            }
        });
    }

    function initLoginForm() {
        const form = document.getElementById('mantis-login-form');
        if (form && !form.dataset.bound) {
            form.dataset.bound = 'true';
            form.addEventListener('submit', async (e) => {
                e.preventDefault();
                const u = document.getElementById('login-username')?.value || '';
                const p = document.getElementById('login-password')?.value || '';
                const btn = document.getElementById('login-submit-btn');
                if (btn) btn.disabled = true;
                try {
                    await login(u, p);
                } catch (_) {
                    // Error message already displayed in #login-modal-error (TS-07)
                } finally {
                    if (btn) btn.disabled = false;
                }
            });
        }
    }

    function showLoginModal() {
        let modal = document.getElementById('mantis-login-overlay');
        if (!modal) {
            modal = document.createElement('div');
            modal.id = 'mantis-login-overlay';
            modal.className = 'mantis-login-overlay';
            modal.innerHTML = `
                <div class="login-card">
                    <div class="login-header">
                        <div class="login-logo">
                            <img src="android-chrome-192x192.png" alt="MANTIS" class="login-mantis-logo">
                        </div>
                        <h2>MANTIS</h2>
                        <p class="login-subtitle">Multi-sources Analysis &amp; Threat Intelligence Search</p>
                    </div>
                    <form id="mantis-login-form" class="login-form">
                        <div id="login-modal-error" class="login-error" style="display:none;"></div>
                        <div class="login-field">
                            <label for="login-username"><span class="material-symbols-outlined" aria-hidden="true">person</span> Username</label>
                            <input type="text" id="login-username" required autocomplete="username" placeholder="Enter username" autofocus>
                        </div>
                        <div class="login-field">
                            <label for="login-password"><span class="material-symbols-outlined" aria-hidden="true">lock</span> Password</label>
                            <input type="password" id="login-password" required autocomplete="current-password" placeholder="Enter password">
                        </div>
                        <button type="submit" class="btn-primary login-btn" id="login-submit-btn">
                            <span class="material-symbols-outlined" aria-hidden="true">login</span> Sign In to MANTIS
                        </button>
                        <div class="login-footer">
                            <span><span class="material-symbols-outlined" aria-hidden="true">terminal</span> Administrator password is generated in server console on startup</span>
                        </div>
                    </form>
                </div>
            `;
            document.body.appendChild(modal);
        }

        initLoginForm();
        modal.style.display = 'flex';
    }

    function hideLoginModal() {
        const modal = document.getElementById('mantis-login-overlay');
        if (modal) modal.style.display = 'none';
    }

    async function renderUserManagementInSettings() {
        let mount = document.getElementById('settings-users-mount');
        if (!mount) return;

        const isAdmin = !!(currentUser && (currentUser.role === 'admin' || currentUser.id === 'workstation_user'));
        if (!isAdmin) {
            mount.innerHTML = '';
            return;
        }

        try {
            const res = await fetch('/api/auth/users');
            if (!res.ok) return;
            const data = await res.json();
            const users = data.users || [];

            mount.innerHTML = `
                <div class="users-mgmt-box">
                    <div class="users-mgmt-header">
                        <div>
                            <h4>${window.MantisNavIcons ? window.MantisNavIcons.renderHeaderIcon(window.MantisNavIcons.forSettings('users')) : '<span class="material-symbols-outlined page-header-icon" data-nav-icon-settings="users" aria-hidden="true">group</span>'} Team Analyst Accounts</h4>
                            <p>Manage team member access. Each analyst maintains their own encrypted API key vault.</p>
                        </div>
                        <div style="display:flex; gap:8px;">
                            <button type="button" class="btn-secondary" id="btn-show-change-pw" style="padding: 6px 14px; font-size: 0.85rem;">
                                <span class="material-symbols-outlined" aria-hidden="true">key</span> Change My Password
                            </button>
                            <button type="button" class="btn-primary" id="btn-show-add-user" style="padding: 6px 14px; font-size: 0.85rem;">
                                <span class="material-symbols-outlined" aria-hidden="true">person_add</span> Add New Analyst
                            </button>
                        </div>
                    </div>

                    <!-- Change Admin Password Form -->
                    <div id="change-pw-form-container" class="user-form-card" style="display:none;">
                        <h5 class="user-form-title"><span class="material-symbols-outlined" aria-hidden="true">lock</span> Change My Password</h5>
                        <div class="user-form-row">
                            <div class="user-form-col">
                                <label for="self-current-password">Current Password</label>
                                <input type="password" id="self-current-password" class="user-form-input" placeholder="Current password">
                            </div>
                            <div class="user-form-col">
                                <label for="self-new-password">New Password</label>
                                <input type="password" id="self-new-password" class="user-form-input" placeholder="Min 8 characters">
                            </div>
                            <div class="user-form-col">
                                <label for="self-confirm-password">Confirm New Password</label>
                                <input type="password" id="self-confirm-password" class="user-form-input" placeholder="Repeat password">
                            </div>
                            <div class="user-form-col-btn">
                                <button type="button" class="btn-primary user-form-submit-btn" id="btn-submit-change-pw">
                                    <span class="material-symbols-outlined" aria-hidden="true">save</span> Update Password
                                </button>
                            </div>
                        </div>
                        <p class="hd-alert error user-form-problem" role="alert" hidden></p>
                    </div>

                    <!-- Create Analyst Account Form -->
                    <div id="add-user-form-container" class="user-form-card" style="display:none;">
                        <h5 class="user-form-title"><span class="material-symbols-outlined" aria-hidden="true">person_add</span> Create Analyst Account</h5>
                        <div class="user-form-row">
                            <div class="user-form-col">
                                <label for="new-user-username">Username</label>
                                <input type="text" id="new-user-username" class="user-form-input" placeholder="e.g. analyst1" autocomplete="off">
                            </div>
                            <div class="user-form-col">
                                <label for="new-user-password">Password</label>
                                <input type="password" id="new-user-password" class="user-form-input" placeholder="Min 8 characters" autocomplete="new-password">
                            </div>
                            <div class="user-form-col-role">
                                <label for="new-user-role">Role</label>
                                <select id="new-user-role" class="user-form-select">
                                    <option value="analyst">Analyst</option>
                                    <option value="admin">Admin</option>
                                </select>
                            </div>
                            <div class="user-form-col-btn">
                                <button type="button" class="btn-primary user-form-submit-btn" id="btn-submit-create-user">
                                    <span class="material-symbols-outlined" aria-hidden="true">add</span> Create Account
                                </button>
                            </div>
                        </div>
                        <p class="hd-alert error user-form-problem" role="alert" hidden></p>
                    </div>

                    <div class="users-table-wrap">
                        <table class="users-table">
                            <thead>
                                <tr>
                                    <th>Username</th>
                                    <th>Role</th>
                                    <th>Status</th>
                                    <th>Created</th>
                                    <th>Last Login</th>
                                    <th style="text-align:right;">Actions</th>
                                </tr>
                            </thead>
                            <tbody>
                                ${users.map(u => {
                                    const active = u.is_active !== 0 && u.is_active !== false;
                                    return `
                                    <tr>
                                        <td><strong>${esc(u.username)}</strong></td>
                                        <td><span class="user-role-tag ${u.role === 'admin' ? 'role-admin' : 'role-analyst'}">${esc(u.role)}</span></td>
                                        <td><span class="user-status-dot${active ? '' : ' is-inactive'}" style="${active ? '' : 'background:#94a3b8;'}"></span> ${active ? 'Active' : 'Disabled'}</td>
                                        <td>${new Date(u.created_at * 1000).toLocaleDateString()}</td>
                                        <td>${u.last_login ? new Date(u.last_login * 1000).toLocaleString() : '<em>Never</em>'}</td>
                                        <td style="text-align:right;">
                                            ${u.id !== currentUser.id ? `
                                                <button type="button" class="btn-secondary btn-toggle-user-active" data-uid="${esc(u.id)}" data-uname="${esc(u.username)}" data-active="${active ? '1' : '0'}" title="${active ? 'Deactivate Account' : 'Reactivate Account'}" style="padding:3px 8px; font-size:0.75rem; margin-right:4px;"><span class="material-symbols-outlined" aria-hidden="true">${active ? 'block' : 'check_circle'}</span></button>
                                                <button type="button" class="btn-secondary btn-reset-user-pw" data-uid="${esc(u.id)}" data-uname="${esc(u.username)}" title="Reset Password" style="padding:3px 8px; font-size:0.75rem; color:#38bdf8; margin-right:4px;"><span class="material-symbols-outlined" aria-hidden="true">key</span></button>
                                                <button type="button" class="btn-secondary btn-del-user" data-uid="${esc(u.id)}" data-uname="${esc(u.username)}" title="Delete User" style="padding:3px 8px; font-size:0.75rem; color:#f87171;"><span class="material-symbols-outlined" aria-hidden="true">delete</span></button>
                                            ` : '<span style="font-size:0.75rem; color:var(--text-muted);">(You)</span>'}
                                        </td>
                                    </tr>`;
                                }).join('')}
                            </tbody>
                        </table>
                    </div>
                </div>
            `;

            /** Shows a problem next to its form, or removes it. Returns false, so a check can end with it. */
            const problem = (box, text = '') => { const el = box.querySelector('.user-form-problem'); el.textContent = text; el.hidden = !text; return false; };
            const pwForm = mount.querySelector('#change-pw-form-container'), userForm = mount.querySelector('#add-user-form-container');
            // Enter in a field sends its form.
            [pwForm, userForm].forEach(form => form?.addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.matches('input')) { e.preventDefault(); form.querySelector('.user-form-submit-btn').click(); } }));

            mount.querySelector('#btn-show-change-pw')?.addEventListener('click', () => {
                const form = mount.querySelector('#change-pw-form-container');
                if (form) form.style.display = form.style.display === 'none' ? 'block' : 'none';
            });

            mount.querySelector('#btn-submit-change-pw')?.addEventListener('click', async () => {
                const cur = mount.querySelector('#self-current-password')?.value || '';
                const nw = mount.querySelector('#self-new-password')?.value || '';
                const cnf = mount.querySelector('#self-confirm-password')?.value || '';

                problem(pwForm);
                if (!cur || !nw) return problem(pwForm, 'Current and new password are required.');
                if (nw.length < 8) return problem(pwForm, 'The new password needs at least 8 characters.');
                if (nw !== cnf) return problem(pwForm, 'The new passwords do not match.');

                try {
                    const resp = await fetch('/api/auth/password', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ current_password: cur, new_password: nw })
                    });
                    const d = await resp.json();
                    if (!resp.ok) throw new Error(d.detail || 'Failed to update password');
                    try { localStorage.removeItem('mantis_token'); sessionStorage.removeItem('mantis_token'); } catch (_) {}
                    window.showNotification(d.message || 'Password changed');
                    const form = mount.querySelector('#change-pw-form-container');
                    if (form) {
                        form.style.display = 'none';
                        mount.querySelector('#self-current-password').value = '';
                        mount.querySelector('#self-new-password').value = '';
                        mount.querySelector('#self-confirm-password').value = '';
                    }
                } catch (err) {
                    problem(pwForm, err.message);
                }
            });

            mount.querySelectorAll('.btn-reset-user-pw').forEach(btn => btn.addEventListener('click', () => {
                const { uid, uname } = btn.dataset, { openModal, escapeHtml } = window.MantisUtils;
                const modal = openModal({
                    title: 'Reset Password',
                    body: `<form id="reset-user-pw" class="cm-form"><p class="hd-muted">New password for ${escapeHtml(uname)}. Tell it to the analyst yourself.</p>
                        <label class="cm-field"><span class="cm-label">New password <small>At least 8 characters</small></span><input type="password" class="hd-input" name="password" autocomplete="new-password" autofocus></label>
                        <p class="hd-alert error user-form-problem" role="alert" hidden></p></form>`,
                    footer: '<button type="button" class="sigma-btn-secondary" data-modal-close>Cancel</button><button type="submit" form="reset-user-pw" class="sigma-btn-primary">Reset Password</button>',
                });
                const save = modal.querySelector('[type="submit"]');
                modal.querySelector('form').addEventListener('submit', async e => {
                    e.preventDefault();
                    const password = e.target.elements.password.value;
                    problem(modal);
                    if (password.length < 8) return problem(modal, 'The password needs at least 8 characters.');
                    save.disabled = true;
                    try {
                        const resp = await fetch(`/api/auth/users/${uid}/password`, {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ new_password: password })
                        });
                        const d = await resp.json();
                        if (!resp.ok) throw new Error(d.detail || 'The password could not be reset');
                        modal.mantisClose(true);
                        window.showNotification(d.message || `Password for '${uname}' reset`);
                    } catch (err) {
                        problem(modal, err.message);
                        save.disabled = false;
                    }
                });
            }));

            mount.querySelector('#btn-show-add-user')?.addEventListener('click', () => {
                const form = mount.querySelector('#add-user-form-container');
                if (form) form.style.display = form.style.display === 'none' ? 'block' : 'none';
            });

            mount.querySelector('#btn-submit-create-user')?.addEventListener('click', async () => {
                const u = mount.querySelector('#new-user-username')?.value.trim();
                const p = mount.querySelector('#new-user-password')?.value;
                const r = mount.querySelector('#new-user-role')?.value || 'analyst';
                problem(userForm);
                if (!u || !p) return problem(userForm, 'Username and password are required.');

                try {
                    const resp = await fetch('/api/auth/users', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ username: u, password: p, role: r })
                    });
                    const d = await resp.json();
                    if (!resp.ok) throw new Error(d.detail || 'Failed to create user');
                    window.showNotification(`Account '${u}' created`);
                    renderUserManagementInSettings();
                } catch (err) {
                    problem(userForm, err.message);
                }
            });

            mount.querySelectorAll('.btn-toggle-user-active').forEach(btn => {
                btn.addEventListener('click', async (e) => {
                    const uid = e.currentTarget.dataset.uid;
                    const uname = e.currentTarget.dataset.uname;
                    const currentlyActive = e.currentTarget.dataset.active === '1';
                    const nextActive = !currentlyActive;
                    const confirmed = window.mantisConfirm
                        ? await window.mantisConfirm({
                            title: nextActive ? 'Reactivate Account' : 'Deactivate Account',
                            message: nextActive
                                ? `Reactivate account '${uname}' so they can sign in again?`
                                : `Deactivate account '${uname}'? Active sessions will be revoked immediately while preserving their cases and evidence attribution.`,
                            confirmText: nextActive ? 'Reactivate' : 'Deactivate',
                            danger: !nextActive,
                            icon: nextActive ? 'person_check' : 'person_off',
                        })
                        : confirm(`${nextActive ? 'Reactivate' : 'Deactivate'} '${uname}'?`);
                    if (!confirmed) return;
                    try {
                        const resp = await fetch(`/api/auth/users/${encodeURIComponent(uid)}/active`, {
                            method: 'PATCH',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ is_active: nextActive }),
                        });
                        const d = await resp.json().catch(() => ({}));
                        if (!resp.ok) throw new Error(d.detail || 'Failed to update account status');
                        window.showNotification?.(`Account '${uname}' ${nextActive ? 'reactivated' : 'deactivated'}.`);
                        renderUserManagementInSettings();
                    } catch (err) {
                        window.mantisAlert
                            ? window.mantisAlert({ title: 'Account Status Error', message: err.message, type: 'error' })
                            : alert(err.message);
                    }
                });
            });

            mount.querySelectorAll('.btn-del-user').forEach(btn => {
                btn.addEventListener('click', async (e) => {
                    const uid = e.currentTarget.dataset.uid;
                    const uname = e.currentTarget.dataset.uname;
                    let confirmed = false;
                    if (window.mantisConfirm) {
                        confirmed = await window.mantisConfirm({
                            title: 'Delete User Account',
                            message: `Are you sure you want to permanently delete user account '${uname}'? This cannot be undone.`,
                            confirmText: 'Delete User',
                            danger: true,
                            icon: 'person_remove'
                        });
                    } else {
                        confirmed = confirm(`Are you sure you want to delete user account '${uname}'?`);
                    }
                    if (confirmed) {
                        try {
                            const resp = await fetch(`/api/auth/users/${uid}`, { method: 'DELETE' });
                            if (!resp.ok) throw new Error('Deletion failed');
                            renderUserManagementInSettings();
                        } catch (err) {
                            if (window.mantisAlert) {
                                window.mantisAlert({ title: 'User Deletion Error', message: err.message, type: 'error' });
                            } else {
                                alert(err.message);
                            }
                        }
                    }
                });
            });
        } catch (err) {
            console.warn('[Auth] Error rendering user management:', err);
        }
    }

    // Intercept fetch calls to enforce same-origin HttpOnly cookie auth and 401 handling in server mode (TS-03)
    const originalFetch = window.fetch;
    window.fetch = async function (resource, init = {}) {
        const options = { ...init };
        if (!options.credentials) {
            options.credentials = 'same-origin';
        }

        const response = await originalFetch.call(this, resource, options);

        if (response.status === 401 && window.isServerMode?.()) {
            const url = typeof resource === 'string' ? resource : (resource?.url || '');
            if (!url.includes('/api/auth/login')) {
                try { localStorage.removeItem('mantis_token'); sessionStorage.removeItem('mantis_token'); } catch (_) {}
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
            initLoginForm();
            checkAuth();
            hookApiKeyInputs();
        });
    } else {
        initLoginForm();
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
        syncUserRoleUI
    };
})();

/* ==========================================================================
   MANTIS — Shared Visualization Studio Utilities & Workspace Persistence
   Used by Diagram, Flow Chart, Mindmap, Map Chart, Mermaid, Chart Creator,
   and Markdown Viewer for unified workspace management, autosave,
   localStorage migration, Case Manager linking, and safe DOM helpers.
   ========================================================================== */
(function () {
    'use strict';

    const HEX_RE = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/;
    const RGB_RE = /^rgba?\(\s*\d{1,3}\s*,\s*\d{1,3}\s*,\s*\d{1,3}(?:\s*,\s*(?:0|1|0?\.\d+))?\s*\)$/;

    const TOOL_TO_TAB = {
        diagram: 'diagram-draw',
        flowchart: 'flowchart-draw',
        mindmap: 'mindmap-draw',
        mapchart: 'mapchart-draw',
        mermaid: 'mermaid-draw',
        chart: 'chart-creator',
        markdown: 'markdown-draw',
    };

    const studioRegistry = new Map(); // toolType -> { getTitle, getPayload, applyDocument, localStorageKey, activeDocId, lastUpdatedAt, dirty, isSaving, pendingResave, suppressAutosave, statusEl, autosaveTimer }
    const DRAFT_USER_MARKER = '::user::', OPEN_MARKER = '::open';
    const TITLE_INPUTS = { diagram: 'dd-diagram-title-input', flowchart: 'fc-diagram-title-input', mindmap: 'mm-title-input', mapchart: 'map-title-input', mermaid: 'mmd-title-input', chart: 'cc-title', markdown: 'md-title-input' };

    function getAuthScope() {
        const isServer = Boolean(window.isServerMode?.() || window.MantisAuth?.isServerMode?.());
        const user = window.MantisAuth && typeof window.MantisAuth.getUser === 'function'
            ? window.MantisAuth.getUser()
            : null;
        const username = user && user.username ? String(user.username).trim() : (isServer ? '' : 'workstation_user');
        return { isServer, username };
    }

    function getScopedDraftKey(baseKey) {
        if (!baseKey) return null;
        const { isServer, username } = getAuthScope();
        if (isServer) {
            if (!username) return null; // Never read/write drafts before Team Server identity is known
            return `${baseKey}${DRAFT_USER_MARKER}${username}`;
        }
        return `${baseKey}${DRAFT_USER_MARKER}${username || 'workstation_user'}`;
    }

    function readLocalDraft(baseKey) {
        if (!baseKey) return null;
        try {
            const scopedKey = getScopedDraftKey(baseKey);
            if (!scopedKey) return null;
            const scopedRaw = localStorage.getItem(scopedKey);
            if (scopedRaw) return JSON.parse(scopedRaw);
            // Only fall back to legacy unscoped key in Workstation mode (never in Team Server mode)
            const { isServer } = getAuthScope();
            if (!isServer) {
                const legacyRaw = localStorage.getItem(baseKey);
                if (legacyRaw) return JSON.parse(legacyRaw);
            }
        } catch (_) { /* ignore corrupt draft */ }
        return null;
    }

    function writeLocalDraft(baseKey, data) {
        if (!baseKey) return false;
        try {
            const scopedKey = getScopedDraftKey(baseKey);
            if (!scopedKey) return false;
            localStorage.setItem(scopedKey, JSON.stringify(data));
            return true;
        } catch (_) {
            return false;
        }
    }

    function clearUserDrafts(usernameOverride) {
        try {
            const targetUser = usernameOverride || getAuthScope().username;
            const suffix = targetUser ? `${DRAFT_USER_MARKER}${targetUser}` : DRAFT_USER_MARKER, ofUser = (k) => (targetUser ? k.endsWith(suffix) || k.endsWith(suffix + OPEN_MARKER) : k.includes(suffix));
            const toDelete = [];
            for (let i = 0; i < localStorage.length; i++) {
                const k = localStorage.key(i);
                if (k && ofUser(k)) toDelete.push(k);
            }
            toDelete.forEach((k) => localStorage.removeItem(k));
        } catch (_) { /* ignore */ }
    }

    /** Remembers beside the draft which saved document is open, so a reload does not turn it into a second document. */
    function rememberOpen(entry) {
        const key = getScopedDraftKey(entry.localStorageKey);
        if (!key) return;
        try {
            if (entry.activeDocId) localStorage.setItem(key + OPEN_MARKER, JSON.stringify({ id: entry.activeDocId, updated_at: entry.lastUpdatedAt, dirty: entry.dirty, title: entry.getTitle?.() }));
            else localStorage.removeItem(key + OPEN_MARKER);
        } catch (_) { /* the draft itself is kept */ }
    }

    async function reopenLast(entry) {
        const key = getScopedDraftKey(entry.localStorageKey);
        let last = null;
        try { last = JSON.parse(localStorage.getItem((key || '') + OPEN_MARKER) || 'null'); } catch (_) { /* no document */ }
        if (!key || !last?.id) return;
        if (last.dirty) { // the draft is newer than the saved document
            if (last.title !== entry.getTitle?.()) return;
            entry.activeDocId = last.id;
            entry.lastUpdatedAt = last.updated_at;
            scheduleAutosave(entry.toolType);
            return;
        }
        try {
            const doc = await api.get(last.id);
            if (!entry.activeDocId && !entry.dirty) applyLoadedDocument(entry, doc);
        } catch (_) { /* deleted or not reachable: the draft stays */ }
    }

    /** Shows a new name in the studio without marking the document as changed. */
    function showTitle(entry, title) {
        const input = document.getElementById(TITLE_INPUTS[entry.toolType]);
        if (!input) return;
        const before = entry.suppressAutosave;
        entry.suppressAutosave = true;
        input.value = title;
        for (const type of ['input', 'change']) input.dispatchEvent(new Event(type, { bubbles: true }));
        entry.suppressAutosave = before;
        if (entry.localStorageKey) writeLocalDraft(entry.localStorageKey, entry.getPayload());
    }

    function esc(v) {
        if (window.MantisUtils && typeof window.MantisUtils.escapeHtml === 'function') {
            return window.MantisUtils.escapeHtml(v);
        }
        return String(v ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function safeColor(c, fallback = '#94a3b8') {
        const s = String(c || '').trim();
        if (HEX_RE.test(s) || RGB_RE.test(s)) return s;
        return fallback;
    }

    function slugTitle(title, fallback = 'mantis-document') {
        const slug = String(title || '')
            .toLowerCase()
            .replace(/[^a-z0-9]+/g, '-')
            .replace(/^-+|-+$/g, '');
        return slug || fallback;
    }

    function downloadBlob(blob, filename) {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    async function copyText(text) {
        try {
            if (navigator.clipboard && navigator.clipboard.writeText) {
                await navigator.clipboard.writeText(text);
                return true;
            }
        } catch (_) { /* fallback below */ }
        try {
            const ta = document.createElement('textarea');
            ta.value = text;
            ta.style.position = 'fixed';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.select();
            document.execCommand('copy');
            ta.remove();
            return true;
        } catch (_) {
            return false;
        }
    }

    function flashButtonLabel(btn, message = 'Copied!', durationMs = 1500) {
        if (!btn) return;
        const labelSpan = btn.querySelector('span:not(.material-symbols-outlined)');
        const iconSpan = btn.querySelector('.material-symbols-outlined');
        if (labelSpan) {
            const origText = labelSpan.dataset.origLabel || labelSpan.textContent;
            labelSpan.dataset.origLabel = origText;
            labelSpan.textContent = message;
            if (iconSpan) {
                const origGlyph = iconSpan.dataset.origGlyph || iconSpan.textContent;
                iconSpan.dataset.origGlyph = origGlyph;
                iconSpan.textContent = 'check';
            }
            clearTimeout(btn._flashTimer);
            btn._flashTimer = setTimeout(() => {
                labelSpan.textContent = origText;
                if (iconSpan && iconSpan.dataset.origGlyph) {
                    iconSpan.textContent = iconSpan.dataset.origGlyph;
                }
            }, durationMs);
        }
    }

    function notify(message, kind = 'info') {
        if (typeof window.showNotification === 'function') {
            window.showNotification(message, kind === 'error' ? 'error' : 'success');
            return;
        }
        let toast = document.getElementById('mantis-studio-toast');
        if (!toast) {
            toast = document.createElement('div');
            toast.id = 'mantis-studio-toast';
            toast.style.cssText = 'position:fixed;bottom:20px;right:24px;z-index:9999;padding:10px 14px;border-radius:8px;background:#111725;border:1px solid #28303D;color:#E2E8F0;font-size:13px;font-family:"Plus Jakarta Sans",sans-serif;pointer-events:none;opacity:0;transition:opacity 0.16s ease;';
            document.body.appendChild(toast);
        }
        toast.textContent = message;
        toast.style.borderColor = kind === 'error' ? 'rgba(239,68,68,0.45)' : '#28303D';
        toast.style.color = kind === 'error' ? '#FCA5A5' : '#E2E8F0';
        toast.style.opacity = '1';
        clearTimeout(toast._t);
        toast._t = setTimeout(() => { toast.style.opacity = '0'; }, 2200);
    }

    async function parseApiError(res) {
        let detail = `HTTP ${res.status}`;
        try {
            const data = await res.json();
            if (data && typeof data.detail === 'string') detail = data.detail;
        } catch (_) { /* ignore */ }
        const err = new Error(detail);
        err.status = res.status;
        return err;
    }

    const api = {
        async list(toolType = '', caseId = null) {
            const params = new URLSearchParams();
            if (toolType) params.set('tool_type', toolType);
            if (caseId != null && caseId !== '') params.set('case_id', String(caseId));
            const qs = params.toString() ? `?${params.toString()}` : '';
            const res = await fetch(`/api/visualizations${qs}`, { credentials: 'same-origin' });
            if (!res.ok) throw await parseApiError(res);
            return res.json();
        },
        async get(id) {
            const res = await fetch(`/api/visualizations/${encodeURIComponent(id)}`, { credentials: 'same-origin' });
            if (!res.ok) throw await parseApiError(res);
            return res.json();
        },
        async create({ tool_type, title, payload, case_id = null }) {
            const res = await fetch('/api/visualizations', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ tool_type, title, payload, case_id }),
            });
            if (!res.ok) throw await parseApiError(res);
            return res.json();
        },
        async update(id, fields) {
            const res = await fetch(`/api/visualizations/${encodeURIComponent(id)}`, {
                method: 'PUT',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(fields),
            });
            if (!res.ok) throw await parseApiError(res);
            return res.json();
        },
        async duplicate(id) {
            const res = await fetch(`/api/visualizations/${encodeURIComponent(id)}/duplicate`, {
                method: 'POST',
                credentials: 'same-origin',
            });
            if (!res.ok) throw await parseApiError(res);
            return res.json();
        },
        async remove(id) {
            const res = await fetch(`/api/visualizations/${encodeURIComponent(id)}`, {
                method: 'DELETE',
                credentials: 'same-origin',
            });
            if (!res.ok) throw await parseApiError(res);
            return res.json();
        },
    };

    function updateStatusBadge(entry, text, stateKind = 'saved', titleHint = '') {
        if (!entry || !entry.statusEl) return;
        entry.statusEl.textContent = text;
        entry.statusEl.className = `mviz-status-pill is-${stateKind}`;
        entry.statusEl.title = titleHint || 'Document persistence status';
    }

    async function saveEntryNow(entry, { isAutosave = false } = {}) {
        if (!entry) return false;
        if (entry.isSaving) {
            entry.pendingResave = true;
            return false;
        }
        const title = (entry.getTitle ? entry.getTitle() : 'Untitled') || 'Untitled';
        const payload = entry.getPayload ? entry.getPayload() : {};
        // Always persist user-scoped local recovery draft before network call
        if (entry.localStorageKey) {
            writeLocalDraft(entry.localStorageKey, payload);
        }
        entry.isSaving = true;
        entry.pendingResave = false;
        updateStatusBadge(entry, 'Saving…', 'saving');
        try {
            let savedDoc;
            if (isAutosave && !entry.activeDocId) {
                updateStatusBadge(entry, 'Local draft', 'dirty', 'Saved locally for your account. Click Save to store on server.');
                return false;
            }
            const revision = await payloadWithFigure(entry, payload);
            if (entry.activeDocId) {
                const body = { title, payload: revision };
                if (entry.lastUpdatedAt) {
                    body.expected_updated_at = entry.lastUpdatedAt;
                }
                const id = entry.activeDocId;
                savedDoc = await api.update(id, body);
                if (entry.activeDocId !== id) return true; // another document was opened meanwhile
            } else {
                savedDoc = await api.create({ tool_type: entry.toolType, title, payload: revision });
                entry.activeDocId = savedDoc.id;
            }
            entry.lastUpdatedAt = savedDoc.updated_at || entry.lastUpdatedAt;
            entry.dirty = false;
            rememberOpen(entry);
            updateStatusBadge(entry, 'Saved', 'saved');
            if (!isAutosave) {
                notify(`Saved "${title}" to workspace`);
            }
            return true;
        } catch (err) {
            entry.dirty = true;
            if (err && err.status === 409) {
                updateStatusBadge(entry, 'Conflict', 'error', 'Document was modified elsewhere. Open Workspace to reload or Save as New.');
                notify('Concurrent edit conflict: document changed elsewhere. Open Workspace to reload or Save as New.', 'error');
            } else if (err && err.status === 404) {
                entry.activeDocId = null;
                entry.lastUpdatedAt = null;
                rememberOpen(entry);
                updateStatusBadge(entry, 'Local draft', 'error', 'Server document was deleted. Click Save to create a new copy.');
                notify('Server document was removed; your local draft is preserved. Click Save to recreate.', 'error');
            } else {
                updateStatusBadge(entry, 'Save failed · Retry', 'error', `Save failed (${err.message}). Click Save to retry; local draft preserved.`);
                if (!isAutosave) {
                    notify('Workspace save failed: ' + err.message, 'error');
                }
            }
            return false;
        } finally {
            entry.isSaving = false;
            if (entry.pendingResave && entry.activeDocId) {
                entry.pendingResave = false;
                scheduleAutosave(entry.toolType);
            }
        }
    }

    function scheduleAutosave(toolType) {
        const entry = studioRegistry.get(toolType);
        if (!entry || entry.suppressAutosave) return;
        entry.dirty = true;
        if (entry.localStorageKey && entry.getPayload) {
            writeLocalDraft(entry.localStorageKey, entry.getPayload());
            rememberOpen(entry);
        }
        updateStatusBadge(
            entry,
            entry.activeDocId ? 'Unsaved' : 'Local draft',
            'dirty',
            entry.activeDocId ? 'Pending automatic sync to workspace' : 'Local user draft (click Save to persist on server)'
        );
        if (!entry.activeDocId) return;
        clearTimeout(entry.autosaveTimer);
        entry.autosaveTimer = setTimeout(() => {
            saveEntryNow(entry, { isAutosave: true });
        }, 2400);
    }

    async function confirmDiscardIfDirty(entry) {
        if (!entry || !entry.dirty) return true;
        const msg = 'You have unsaved changes in this studio. Discard unsaved changes and switch documents?';
        if (typeof window.mantisConfirm === 'function') {
            return Boolean(await window.mantisConfirm({ title: 'Unsaved Changes', message: msg, danger: true }));
        }
        return window.confirm(msg);
    }

    function applyLoadedDocument(entry, doc) {
        clearTimeout(entry.autosaveTimer);
        const own = doc.can_edit !== false; // a colleague's document that a case shares opens as a copy
        entry.activeDocId = own ? doc.id : null;
        entry.lastUpdatedAt = own ? doc.updated_at || null : null;
        entry.dirty = false;
        entry.suppressAutosave = true;
        try {
            if (entry.applyDocument) entry.applyDocument(doc);
        } finally {
            entry.suppressAutosave = false;
        }
        if (entry.localStorageKey && entry.getPayload) writeLocalDraft(entry.localStorageKey, entry.getPayload());
        rememberOpen(entry);
        if (own) updateStatusBadge(entry, 'Saved', 'saved');
        else updateStatusBadge(entry, 'Shared, read only', 'saved', `Owned by ${doc.owner_id}. Save to keep your own copy.`);
    }

    const caseLabel = (id) => `TI-${String(id).padStart(6, '0')}`;

    async function payloadWithFigure(entry, payload) {
        if (!entry.getFigure) return payload;
        const snapshot = structuredClone(payload);
        delete snapshot._report_png;
        try {
            const png = await window.MantisCanvasCore.figurePng(entry.getFigure());
            if (png) snapshot._report_png = png;
        } catch {
            // The editable revision can still be saved when the preview cannot be rendered.
        }
        return snapshot;
    }

    function attachWorkspaceControls(opts) {
        const { toolType, container, getTitle, getPayload, getFigure, applyDocument, localStorageKey } = opts || {};
        if (!toolType || !container) return null;

        const existing = studioRegistry.get(toolType) || {};
        const entry = {
            ...existing,
            toolType,
            getTitle,
            getPayload,
            getFigure,
            applyDocument,
            localStorageKey: localStorageKey || existing.localStorageKey || null,
            activeDocId: existing.activeDocId || null,
            dirty: false,
        };
        studioRegistry.set(toolType, entry);
        window.MantisCanvasCore?.attachStudioPanels(toolType);

        if (container.querySelector(`[data-mviz-bar="${toolType}"]`)) {
            entry.statusEl = container.querySelector(`[data-mviz-status="${toolType}"]`);
            return entry;
        }

        const bar = document.createElement('div');
        bar.className = 'mviz-bar';
        bar.dataset.mvizBar = toolType;
        bar.innerHTML = `
            <span class="mviz-status-pill is-saved" data-mviz-status="${esc(toolType)}" title="Document persistence status">Local draft</span>
            <button type="button" class="mviz-ws-btn" data-mviz-save="${esc(toolType)}" title="Save to MANTIS Workspace (Ctrl+S)" aria-label="Save to Workspace">
                <span class="material-symbols-outlined ms-sm" aria-hidden="true">save</span>
                <span>Save</span>
            </button>
            <button type="button" class="mviz-ws-btn" data-mviz-open-drawer="${esc(toolType)}" title="Open saved documents, migrate local drafts, or link to a case" aria-label="Open Workspace">
                <span class="material-symbols-outlined ms-sm" aria-hidden="true">folder_managed</span>
                <span>Workspace</span>
            </button>
        `;
        container.insertBefore(bar, container.firstChild);
        entry.statusEl = bar.querySelector(`[data-mviz-status="${toolType}"]`);
        window.MantisCanvasCore?.attachFocusButton(container);

        bar.querySelector(`[data-mviz-save="${toolType}"]`).addEventListener('click', () => {
            clearTimeout(entry.autosaveTimer);
            saveEntryNow(entry, { isAutosave: false });
        });

        entry.statusEl.addEventListener('click', () => {
            if (entry.statusEl.classList.contains('is-error') && entry.activeDocId) {
                clearTimeout(entry.autosaveTimer);
                saveEntryNow(entry, { isAutosave: false });
            }
        });

        bar.querySelector(`[data-mviz-open-drawer="${toolType}"]`).addEventListener('click', () => {
            openWorkspaceDrawer(entry);
        });

        reopenLast(entry);
        return entry;
    }

    const saveNow = (toolType) => {
        const entry = studioRegistry.get(toolType);
        clearTimeout(entry?.autosaveTimer);
        return saveEntryNow(entry);
    };

    // Ctrl+S saves the open studio to the Workspace, wherever the cursor is.
    window.addEventListener('keydown', (ev) => {
        if (!(ev.ctrlKey || ev.metaKey) || ev.shiftKey || ev.altKey || ev.key.toLowerCase() !== 's') return;
        const open = [...studioRegistry.values()].find((entry) => entry.statusEl?.getClientRects().length);
        if (!open) return;
        ev.preventDefault();
        ev.stopImmediatePropagation();
        if (!ev.repeat) saveNow(open.toolType);
    }, true);

    /**
     * Call before a template, blank canvas or project file replaces what is on screen: the saved
     * document is brought up to date and closed, so autosave cannot write the new content over it.
     */
    function startNewDocument(toolType) {
        const entry = studioRegistry.get(toolType);
        if (!entry?.activeDocId) return;
        clearTimeout(entry.autosaveTimer);
        if (entry.dirty) {
            const id = entry.activeDocId;
            const title = entry.getTitle();
            const body = { title, ...(entry.lastUpdatedAt && { expected_updated_at: entry.lastUpdatedAt }) };
            payloadWithFigure(entry, entry.getPayload())
                .then((payload) => api.update(id, { ...body, payload }))
                .catch((err) => notify(`The last changes to "${title}" could not be saved: ${err.message}`, 'error'));
        }
        entry.activeDocId = null;
        entry.lastUpdatedAt = null;
        entry.dirty = false;
        rememberOpen(entry);
    }

    async function openWorkspaceDrawer(opts) {
        const entry = (opts && opts.toolType && studioRegistry.get(opts.toolType)) || opts || {};
        const { toolType, getTitle, getPayload, applyDocument, localStorageKey } = { ...entry, ...(opts || {}) };
        if (!toolType) return;

        let modal = document.getElementById('mantis-viz-drawer-modal');
        if (modal) modal.remove();

        const hasLocalDraft = Boolean(localStorageKey && readLocalDraft(localStorageKey));

        modal = document.createElement('div');
        modal.id = 'mantis-viz-drawer-modal';
        modal.className = 'mviz-modal-backdrop';
        modal.innerHTML = `
            <div class="mviz-modal" role="dialog" aria-modal="true" aria-label="Workspace Documents">
                <div class="mviz-modal-head">
                    <div class="mviz-modal-title">
                        <span class="material-symbols-outlined" aria-hidden="true">folder_managed</span>
                        <strong>Workspace Documents</strong>
                        <span class="mviz-tool-tag">${esc(toolType)}</span>
                    </div>
                    <button type="button" id="mviz-close" class="mviz-icon-close" aria-label="Close">
                        <span class="material-symbols-outlined" aria-hidden="true">close</span>
                    </button>
                </div>
                <div class="mviz-modal-savebar">
                    <input type="text" id="mviz-save-title" value="${esc(getTitle ? getTitle() : 'Untitled')}" placeholder="Document title..." class="mviz-input" />
                    <div id="mviz-case-select" class="mviz-case"></div>
                    <button type="button" id="mviz-save-new" class="mviz-btn-primary">
                        <span class="material-symbols-outlined ms-sm" aria-hidden="true">save</span> Save as New
                    </button>
                </div>
                ${hasLocalDraft ? `
                <div class="mviz-migrate-bar">
                    <span class="mviz-migrate-text">
                        <span class="material-symbols-outlined ms-sm" aria-hidden="true">history</span>
                        Browser local draft detected. Migrate non-destructively to server workspace?
                    </span>
                    <button type="button" id="mviz-migrate-local" class="mviz-ws-btn">
                        <span class="material-symbols-outlined ms-sm" aria-hidden="true">upload</span> Migrate Local Draft
                    </button>
                </div>` : ''}
                <p class="mviz-note">A document that is linked to a case can be read by all analysts. Only its owner can change it.</p>
                <div id="mviz-list" class="mviz-list">
                    <div class="mviz-empty">Loading saved documents...</div>
                </div>
            </div>
        `;
        document.body.appendChild(modal);

        const back = document.activeElement;
        const release = window.MantisUtils.keepFocus(modal, () => close());
        const close = () => {
            release();
            modal.remove();
            if (back?.isConnected) back.focus();
        };
        modal.querySelector('#mviz-close').focus();
        modal.querySelector('#mviz-close').addEventListener('click', close);
        modal.addEventListener('click', (e) => { if (e.target === modal) close(); });

        const casePicker = window.CaseTools?.caseSelect(modal.querySelector('#mviz-case-select'), { placeholder: 'Link to a case (optional)' });

        async function refreshList() {
            const listEl = modal.querySelector('#mviz-list');
            try {
                const data = await api.list(toolType);
                const items = data.items || [];
                if (!items.length) {
                    listEl.innerHTML = '<div class="mviz-empty">No saved documents yet. Save the current workspace above or migrate your local draft.</div>';
                    return;
                }
                listEl.innerHTML = items.map((doc) => `
                    <div class="mviz-row ${entry.activeDocId === doc.id ? 'is-active' : ''}">
                        <div class="mviz-row-main">
                            <div class="mviz-row-title">${esc(doc.title)}</div>
                            <div class="mviz-row-meta">
                                Updated ${esc((doc.updated_at || '').slice(0, 19).replace('T', ' '))}
                                ${doc.can_edit === false ? `, owned by ${esc(doc.owner_id)}` : ''}
                                ${doc.case_id ? `<button type="button" class="mviz-case-link" data-mviz-case="${doc.case_id}">Open ${esc(caseLabel(doc.case_id))}</button>` : ''}
                            </div>
                        </div>
                        <div class="mviz-row-actions">
                            <button type="button" class="mviz-ws-btn" data-mviz-open="${doc.id}">Open</button>
                            ${doc.can_edit === false ? '' : `<button type="button" class="mviz-icon-btn" data-mviz-link="${doc.id}" data-mviz-linked="${doc.case_id || ''}" data-mviz-title="${esc(doc.title)}" title="${doc.case_id ? 'Unlink from case' : 'Add to case'}" aria-label="${doc.case_id ? 'Unlink from case' : 'Add to case'}"><span class="material-symbols-outlined ms-sm" aria-hidden="true">${doc.case_id ? 'link_off' : 'link'}</span></button>`}
                            <button type="button" class="mviz-icon-btn" data-mviz-rename="${doc.id}" data-mviz-title="${esc(doc.title)}" title="Rename" aria-label="Rename"><span class="material-symbols-outlined ms-sm" aria-hidden="true">edit</span></button>
                            <button type="button" class="mviz-icon-btn" data-mviz-dup="${doc.id}" title="Duplicate" aria-label="Duplicate"><span class="material-symbols-outlined ms-sm" aria-hidden="true">content_copy</span></button>
                            <button type="button" class="mviz-icon-btn is-danger" data-mviz-del="${doc.id}" title="Delete" aria-label="Delete"><span class="material-symbols-outlined ms-sm" aria-hidden="true">delete</span></button>
                        </div>
                    </div>
                `).join('');
            } catch (err) {
                listEl.innerHTML = `<div class="mviz-empty is-error">Failed to load documents: ${esc(err.message)}</div>`;
            }
        }

        modal.querySelector('#mviz-save-new').addEventListener('click', async () => {
            const title = modal.querySelector('#mviz-save-title').value.trim() || 'Untitled';
            const caseVal = casePicker?.value?.id;
            try {
                const created = await api.create({
                    tool_type: toolType,
                    title,
                    payload: await payloadWithFigure(entry, getPayload ? getPayload() : {}),
                    case_id: caseVal ? Number(caseVal) : null,
                });
                clearTimeout(entry.autosaveTimer);
                entry.activeDocId = created.id;
                entry.lastUpdatedAt = created.updated_at || null;
                entry.dirty = false;
                showTitle(entry, created.title);
                rememberOpen(entry);
                updateStatusBadge(entry, 'Saved', 'saved');
                notify('Saved to workspace');
                refreshList();
            } catch (err) {
                notify('Save failed: ' + err.message, 'error');
            }
        });

        modal.querySelector('#mviz-migrate-local')?.addEventListener('click', async () => {
            try {
                const parsed = readLocalDraft(localStorageKey) || (getPayload ? getPayload() : {});
                const title = (parsed && parsed.title) || (getTitle ? getTitle() : `Migrated ${toolType}`);
                const created = await api.create({
                    tool_type: toolType,
                    title: `${title} (Migrated)`,
                    payload: parsed,
                    case_id: null,
                });
                entry.activeDocId = created.id;
                entry.lastUpdatedAt = created.updated_at || null;
                entry.dirty = false;
                showTitle(entry, created.title);
                rememberOpen(entry);
                updateStatusBadge(entry, 'Migrated', 'saved');
                notify('Local draft migrated to workspace (local copy preserved)');
                refreshList();
            } catch (err) {
                notify('Migration failed: ' + err.message, 'error');
            }
        });

        modal.querySelector('#mviz-list').addEventListener('click', async (e) => {
            const openBtn = e.target.closest('[data-mviz-open]');
            if (openBtn) {
                if (!await confirmDiscardIfDirty(entry)) return;
                try {
                    const doc = await api.get(openBtn.dataset.mvizOpen);
                    applyLoadedDocument(entry, doc);
                    notify(`Loaded "${doc.title}"`);
                    close();
                } catch (err) {
                    notify('Load failed: ' + err.message, 'error');
                }
                return;
            }
            const caseBtn = e.target.closest('[data-mviz-case]');
            if (caseBtn) {
                close();
                window.tiCases?.openCase(caseBtn.dataset.mvizCase, 'visualizations');
                return;
            }
            const linkBtn = e.target.closest('[data-mviz-link]');
            if (linkBtn) {
                const { mvizLink: id, mvizLinked: linked, mvizTitle: title } = linkBtn.dataset;
                if (!linked) {
                    close();
                    window.CaseTools.addToCase({ extra: { visualization_id: Number(id) }, summary: `<p>${esc(title)}</p>`, notice: 'All analysts can read a linked document. Only its owner can change it.', open: 'visualizations' });
                    return;
                }
                if (!await window.mantisConfirm({ title: 'Unlink from case', message: `Unlink "${title}" from ${caseLabel(linked)}? The document is not deleted.`, confirmText: 'Unlink' })) return;
                try {
                    await api.update(id, { clear_case: true });
                    window.tiCases?.changed(Number(linked));
                    refreshList();
                } catch (err) {
                    notify('Unlink failed: ' + err.message, 'error');
                }
                return;
            }
            const renBtn = e.target.closest('[data-mviz-rename]');
            if (renBtn) {
                const next = window.prompt('Rename document:', renBtn.dataset.mvizTitle || '');
                if (next && next.trim()) {
                    try {
                        const doc = await api.update(renBtn.dataset.mvizRename, { title: next.trim() });
                        if (entry.activeDocId === doc.id) {
                            entry.lastUpdatedAt = doc.updated_at;
                            showTitle(entry, doc.title);
                            rememberOpen(entry);
                        }
                        refreshList();
                    } catch (err) {
                        notify('Rename failed: ' + err.message, 'error');
                    }
                }
                return;
            }
            const dupBtn = e.target.closest('[data-mviz-dup]');
            if (dupBtn) {
                try {
                    await api.duplicate(dupBtn.dataset.mvizDup);
                    notify('Document duplicated');
                    refreshList();
                } catch (err) {
                    notify('Duplicate failed: ' + err.message, 'error');
                }
                return;
            }
            const delBtn = e.target.closest('[data-mviz-del]');
            if (delBtn) {
                const ok = typeof window.mantisConfirm === 'function'
                    ? await window.mantisConfirm({ title: 'Delete Document', message: 'Permanently delete this saved visualization?', danger: true })
                    : window.confirm('Permanently delete this saved visualization?');
                if (!ok) return;
                try {
                    const delId = Number(delBtn.dataset.mvizDel);
                    await api.remove(delId);
                    if (entry.activeDocId === delId) {
                        clearTimeout(entry.autosaveTimer);
                        entry.activeDocId = null;
                        entry.lastUpdatedAt = null;
                        rememberOpen(entry);
                        updateStatusBadge(entry, 'Local draft', 'dirty');
                    }
                    notify('Document deleted');
                    refreshList();
                } catch (err) {
                    notify('Delete failed: ' + err.message, 'error');
                }
            }
        });

        refreshList();
    }

    async function openDocumentInStudio(docId) {
        try {
            const doc = await api.get(docId);
            const tab = TOOL_TO_TAB[doc.tool_type];
            if (!tab) return;
            const navBtn = document.querySelector(`.top-nav .nav-item[data-tab="${tab}"], .nav-item[data-tab="${tab}"]`);
            if (navBtn) navBtn.click();
            setTimeout(async () => {
                const entry = studioRegistry.get(doc.tool_type);
                if (entry && entry.applyDocument) {
                    if (!await confirmDiscardIfDirty(entry)) return;
                    applyLoadedDocument(entry, doc);
                    notify(`Opened "${doc.title}"`);
                }
            }, 220);
        } catch (err) {
            notify('Could not open visualization: ' + err.message, 'error');
        }
    }

    async function openWithGeneratedDocument(toolType, title, payload, caseId = null) {
        const doc = await api.create({ tool_type: toolType, title, payload, case_id: caseId });
        await openDocumentInStudio(doc.id);
        return doc;
    }

    /** Opens a studio when the account is known: the drafts belong to an account, and a studio reads its draft only once. */
    let waiting = '';
    function open(name) {
        if (window.MantisAuth?.getUser()) return void window[name]?.();
        if (!waiting) document.addEventListener('mantis:user-ready', () => { const next = waiting; waiting = ''; window[next]?.(); }, { once: true });
        waiting = name;
    }
    // The canvas of the person before must not reach the next one.
    document.addEventListener('mantis:user-changed', () => {
        if (!studioRegistry.size) return;
        studioRegistry.forEach((entry) => { clearTimeout(entry.autosaveTimer); entry.suppressAutosave = true; entry.localStorageKey = null; });
        window.location.reload();
    });

    /** Text of an opened file, or null with a message when it holds no readable text. The open document stays. */
    function fileText(value) {
        const text = String(value || '');
        if (text.trim() && !text.includes('\0')) return text;
        notify('This file holds no readable text. The open document was not changed.', 'error');
        return null;
    }

    window.MantisStudio = {
        fileText,
        open,
        esc,
        safeColor,
        slugTitle,
        downloadBlob,
        copyText,
        flashButtonLabel,
        notify,
        api,
        attachWorkspaceControls,
        scheduleAutosave,
        saveEntryNow,
        saveNow,
        startNewDocument,
        openWorkspaceDrawer,
        openDocumentInStudio,
        openWithGeneratedDocument,
        getScopedDraftKey,
        readLocalDraft,
        writeLocalDraft,
        clearUserDrafts,
    };
})();

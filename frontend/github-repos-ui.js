/**
 * MANTIS Settings — GitHub Target Repositories (Structured Catalog + Bulk Edit)
 *
 * Syncs bidirectionally with #github-repos and #btn-save-repos so all existing
 * app.js localStorage/save/search logic continues working unchanged.
 */
(function () {
    'use strict';

    const DEFAULT_REPOS = [
        'mthcht/ThreatHunting-Keywords',
        'mthcht/ThreatIntel-Reports',
        'alexander-hanel/APTnotes-md',
        'blackorbird/APT_REPORT',
        'ThreatLabz/ransomware_notes',
    ];

    const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

    function esc(v) {
        return String(v == null ? '' : v)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function parseRepos(raw) {
        const seen = new Set();
        const out = [];
        String(raw || '').split(/\r?\n/).forEach((line) => {
            const cleaned = line.trim().replace(/^https?:\/\/github\.com\//i, '').replace(/\/+$/, '');
            if (!cleaned) return;
            const key = cleaned.toLowerCase();
            if (!seen.has(key)) {
                seen.add(key);
                out.push(cleaned);
            }
        });
        return out;
    }

    let savedText = '';
    let bulkMode = false;

    function getTextarea() {
        return document.getElementById('github-repos');
    }

    function syncDirtyState() {
        const ta = getTextarea();
        const chip = document.getElementById('gh-dirty-chip');
        const saveBtn = document.getElementById('btn-save-repos');
        if (!ta) return;
        const current = parseRepos(ta.value).join('\n');
        const dirty = current !== savedText;
        if (chip) {
            if (dirty) {
                chip.className = 'ai-state-chip modified';
                chip.innerHTML = '<span class="material-symbols-outlined" aria-hidden="true">edit_square</span> Unsaved changes';
            } else {
                chip.className = 'ai-state-chip neutral';
                chip.innerHTML = '<span class="material-symbols-outlined" aria-hidden="true">check_circle</span> Saved';
            }
        }
        if (saveBtn) {
            saveBtn.classList.toggle('is-dirty', dirty);
        }
    }

    function renderList() {
        const ta = getTextarea();
        const listEl = document.getElementById('gh-repo-list');
        const countEl = document.getElementById('gh-repo-count');
        if (!ta || !listEl) return;

        const repos = parseRepos(ta.value);
        if (countEl) countEl.textContent = `${repos.length} ${repos.length === 1 ? 'repository' : 'repositories'}`;

        if (!repos.length) {
            listEl.innerHTML = `<div class="gh-empty">No target repositories configured. Add one above or restore defaults.</div>`;
            syncDirtyState();
            return;
        }

        listEl.innerHTML = repos.map((repo) => `
            <div class="gh-repo-row" data-repo="${esc(repo)}">
                <div class="gh-repo-main">
                    <span class="material-symbols-outlined" aria-hidden="true">code</span>
                    <span class="gh-repo-name">${esc(repo)}</span>
                </div>
                <div class="gh-repo-actions">
                    <span class="gh-repo-status">Active</span>
                    <a class="gh-icon-btn" href="https://github.com/${encodeURI(repo)}" target="_blank" rel="noopener noreferrer" title="Open on GitHub" aria-label="Open ${esc(repo)} on GitHub">
                        <span class="material-symbols-outlined" aria-hidden="true">open_in_new</span>
                    </a>
                    <button type="button" class="gh-icon-btn gh-remove-btn" data-remove-repo="${esc(repo)}" title="Remove repository" aria-label="Remove ${esc(repo)}">
                        <span class="material-symbols-outlined" aria-hidden="true">delete</span>
                    </button>
                </div>
            </div>
        `).join('');

        listEl.querySelectorAll('[data-remove-repo]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const target = (btn.dataset.removeRepo || '').toLowerCase();
                const next = parseRepos(ta.value).filter((r) => r.toLowerCase() !== target);
                ta.value = next.join('\n');
                ta.dispatchEvent(new Event('input', { bubbles: true }));
                renderList();
            });
        });

        syncDirtyState();
    }

    function showError(msg) {
        const el = document.getElementById('gh-add-error');
        if (!el) return;
        if (!msg) {
            el.hidden = true;
            el.textContent = '';
        } else {
            el.textContent = msg;
            el.hidden = false;
        }
    }

    function addRepoFromInput() {
        const input = document.getElementById('gh-repo-add-input');
        const ta = getTextarea();
        if (!input || !ta) return;
        const raw = (input.value || '').trim().replace(/^https?:\/\/github\.com\//i, '').replace(/\/+$/, '');
        if (!raw) {
            showError('Enter a repository in owner/repository format (e.g. SigmaHQ/sigma).');
            input.focus();
            return;
        }
        if (!REPO_RE.test(raw)) {
            showError('Invalid format. Expected owner/repository (e.g. mthcht/ThreatHunting-Keywords).');
            input.focus();
            return;
        }
        const current = parseRepos(ta.value);
        if (current.some((r) => r.toLowerCase() === raw.toLowerCase())) {
            showError(`${raw} is already in the target list.`);
            input.focus();
            return;
        }
        showError('');
        current.push(raw);
        ta.value = current.join('\n');
        ta.dispatchEvent(new Event('input', { bubbles: true }));
        input.value = '';
        renderList();
        input.focus();
    }

    function init() {
        const ta = getTextarea();
        if (!ta) return;

        // Capture baseline after app.js populates #github-repos from localStorage
        setTimeout(() => {
            savedText = parseRepos(ta.value).join('\n');
            renderList();
        }, 0);

        document.getElementById('gh-repo-add-btn')?.addEventListener('click', addRepoFromInput);
        document.getElementById('gh-repo-add-input')?.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                e.preventDefault();
                addRepoFromInput();
            } else {
                showError('');
            }
        });

        document.getElementById('gh-toggle-bulk')?.addEventListener('click', () => {
            bulkMode = !bulkMode;
            const bulkWrap = document.getElementById('gh-bulk-wrap');
            const listEl = document.getElementById('gh-repo-list');
            const btn = document.getElementById('gh-toggle-bulk');
            if (bulkWrap) bulkWrap.hidden = !bulkMode;
            if (listEl) listEl.hidden = bulkMode;
            if (btn) {
                btn.innerHTML = bulkMode
                    ? '<span class="material-symbols-outlined" aria-hidden="true">list</span> List View'
                    : '<span class="material-symbols-outlined" aria-hidden="true">code</span> Bulk Edit';
            }
            if (!bulkMode) renderList();
        });

        document.getElementById('gh-reset-defaults')?.addEventListener('click', () => {
            ta.value = DEFAULT_REPOS.join('\n');
            ta.dispatchEvent(new Event('input', { bubbles: true }));
            showError('');
            renderList();
        });

        ta.addEventListener('input', () => {
            if (!bulkMode) renderList();
            else syncDirtyState();
        });

        document.getElementById('btn-save-repos')?.addEventListener('click', () => {
            setTimeout(() => {
                savedText = parseRepos(ta.value).join('\n');
                syncDirtyState();
            }, 0);
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();

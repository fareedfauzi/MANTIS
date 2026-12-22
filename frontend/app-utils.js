/**
 * MANTIS Shared Frontend Utilities (extracted from app.js in Phase 6).
 * Exposes window.MantisUtils for safe HTML escaping, IOC defanging, and formatting.
 */
(function () {
    'use strict';

    function escapeHtml(val) {
        return String(val ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function defangIoc(val) {
        const s = String(val ?? '').trim();
        if (!s) return '';
        return s
            .replace(/^https:\/\//i, 'hxxps://')
            .replace(/^http:\/\//i, 'hxxp://')
            .replace(/\./g, '[.]');
    }

    function formatBytes(bytes) {
        const n = Number(bytes) || 0;
        if (n >= 1024 * 1024 * 1024) return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
        if (n >= 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + ' MB';
        if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
        return n + ' B';
    }

    window.MantisUtils = {
        escapeHtml,
        defangIoc,
        formatBytes,
    };
})();

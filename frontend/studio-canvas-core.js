/* ==========================================================================
   MANTIS — Shared HTML5 Canvas Core (Diagram & Flow Chart)
   Consolidates reusable canvas lifecycle, viewport math, font helpers,
   image caching, history management, keyboard bindings, and PNG export.
   ========================================================================== */
(function () {
    'use strict';

    const FONT_OPTIONS = [
        { id: 'Plus Jakarta Sans', label: 'Plus Jakarta Sans (UI)' },
        { id: 'JetBrains Mono', label: 'JetBrains Mono (Code)' },
        { id: 'IBM Plex Mono', label: 'IBM Plex Mono (Technical)' },
        { id: 'Inter', label: 'Inter (Clean Sans)' },
        { id: 'Space Grotesk', label: 'Space Grotesk (Geometric)' },
        { id: 'Merriweather', label: 'Merriweather (Editorial)' },
    ];

    function uid(prefix = 'id') {
        return `${prefix}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`;
    }

    function snap(val, gridSize = 20, enabled = true) {
        if (!enabled || !gridSize) return val;
        return Math.round(val / gridSize) * gridSize;
    }

    function hexToRgba(hex, alpha = 1) {
        const clean = String(hex || '#94a3b8').replace('#', '').trim();
        let r = 148, g = 163, b = 184;
        if (clean.length === 3) {
            r = parseInt(clean[0] + clean[0], 16);
            g = parseInt(clean[1] + clean[1], 16);
            b = parseInt(clean[2] + clean[2], 16);
        } else if (clean.length >= 6) {
            r = parseInt(clean.slice(0, 2), 16);
            g = parseInt(clean.slice(2, 4), 16);
            b = parseInt(clean.slice(4, 6), 16);
        }
        if (Number.isNaN(r) || Number.isNaN(g) || Number.isNaN(b)) {
            r = 148; g = 163; b = 184;
        }
        return `rgba(${r}, ${g}, ${b}, ${alpha})`;
    }

    function buildCanvasFont(opts = {}) {
        const weight = opts.bold ? '700' : (opts.weight || '500');
        const style = opts.italic ? 'italic ' : '';
        const size = Number(opts.size) || 13;
        const family = opts.family || 'Plus Jakarta Sans';
        return `${style}${weight} ${size}px "${family}", system-ui, sans-serif`;
    }

    function roundRectPath(ctx, x, y, w, h, r = 8) {
        const radius = Math.max(0, Math.min(r, w / 2, h / 2));
        ctx.beginPath();
        ctx.moveTo(x + radius, y);
        ctx.lineTo(x + w - radius, y);
        ctx.quadraticCurveTo(x + w, y, x + w, y + radius);
        ctx.lineTo(x + w, y + h - radius);
        ctx.quadraticCurveTo(x + w, y + h, x + w - radius, y + h);
        ctx.lineTo(x + radius, y + h);
        ctx.quadraticCurveTo(x, y + h, x, y + h - radius);
        ctx.lineTo(x, y + radius);
        ctx.quadraticCurveTo(x, y, x + radius, y);
        ctx.closePath();
    }

    function screenToWorld(clientX, clientY, canvas, panX, panY, zoom) {
        const rect = canvas.getBoundingClientRect();
        const z = zoom || 1;
        return {
            x: (clientX - rect.left - panX) / z,
            y: (clientY - rect.top - panY) / z,
        };
    }

    function worldToScreen(wx, wy, panX, panY, zoom) {
        const z = zoom || 1;
        return {
            x: wx * z + panX,
            y: wy * z + panY,
        };
    }

    function createImageCache(onLoaded) {
        const cache = new Map();
        return {
            get(src) {
                if (!src) return null;
                if (cache.has(src)) {
                    const entry = cache.get(src);
                    return entry.ready ? entry.img : null;
                }
                const img = new Image();
                const entry = { img, ready: false, failed: false };
                cache.set(src, entry);
                img.onload = () => {
                    entry.ready = true;
                    if (typeof onLoaded === 'function') onLoaded(src, img);
                };
                img.onerror = () => {
                    entry.failed = true;
                };
                img.src = src;
                return null;
            },
            clear() { cache.clear(); },
        };
    }

    function createAnimationController(paneId, shouldTick, onTick) {
        let frameId = null;
        const step = () => {
            const pane = document.getElementById(paneId);
            if (!pane || pane.style.display === 'none') {
                frameId = null;
                return;
            }
            if (!shouldTick || shouldTick()) {
                onTick();
            }
            frameId = requestAnimationFrame(step);
        };
        return {
            start() {
                if (frameId !== null) return;
                frameId = requestAnimationFrame(step);
            },
            stop() {
                if (frameId !== null) {
                    cancelAnimationFrame(frameId);
                    frameId = null;
                }
            },
            isRunning() { return frameId !== null; },
        };
    }

    function createHistoryManager(maxDepth = 50) {
        let stack = [];
        let index = -1;
        return {
            push(snapshotObj) {
                const clone = JSON.stringify(snapshotObj);
                if (index >= 0 && stack[index] === clone) return;
                stack = stack.slice(0, index + 1);
                stack.push(clone);
                if (stack.length > maxDepth) stack.shift();
                index = stack.length - 1;
            },
            undo() {
                if (index <= 0) return null;
                index--;
                return JSON.parse(stack[index]);
            },
            redo() {
                if (index >= stack.length - 1) return null;
                index++;
                return JSON.parse(stack[index]);
            },
            canUndo() { return index > 0; },
            canRedo() { return index < stack.length - 1; },
            reset(initial) {
                stack = [];
                index = -1;
                if (initial) this.push(initial);
            },
        };
    }

    function bindCanvasKeyboard(paneId, handlers = {}) {
        const onKeyDown = (e) => {
            const pane = document.getElementById(paneId);
            if (!pane || pane.style.display === 'none') return;
            const tag = (e.target && e.target.tagName) ? e.target.tagName.toLowerCase() : '';
            if (tag === 'input' || tag === 'textarea' || tag === 'select' || e.target?.isContentEditable) return;

            if (e.code === 'Space' && handlers.onSpaceDown) {
                handlers.onSpaceDown(e);
                return;
            }
            const k = e.key.toLowerCase();
            if ((e.ctrlKey || e.metaKey) && k === 'z') {
                e.preventDefault();
                if (e.shiftKey && handlers.onRedo) handlers.onRedo();
                else if (handlers.onUndo) handlers.onUndo();
                return;
            }
            if ((e.ctrlKey || e.metaKey) && k === 'y' && handlers.onRedo) {
                e.preventDefault();
                handlers.onRedo();
                return;
            }
            if ((e.ctrlKey || e.metaKey) && k === 's' && handlers.onSave) {
                e.preventDefault();
                handlers.onSave();
                return;
            }
            if ((e.key === 'Delete' || e.key === 'Backspace') && handlers.onDelete) {
                if (handlers.onDelete(e) !== false) e.preventDefault();
                return;
            }
            if (!e.ctrlKey && !e.metaKey && !e.altKey && handlers.toolMap && handlers.toolMap[k] && handlers.onMode) {
                e.preventDefault();
                handlers.onMode(handlers.toolMap[k]);
            }
        };
        const onKeyUp = (e) => {
            if (e.code === 'Space' && handlers.onSpaceUp) handlers.onSpaceUp(e);
        };
        window.addEventListener('keydown', onKeyDown);
        window.addEventListener('keyup', onKeyUp);
        return () => {
            window.removeEventListener('keydown', onKeyDown);
            window.removeEventListener('keyup', onKeyUp);
        };
    }

    function fillBackground(ctx, width, height, mode) {
        if (mode === 'transparent') return;
        ctx.fillStyle = mode === 'white' ? '#ffffff' : '#0f172a';
        ctx.fillRect(0, 0, width, height);
    }

    async function figurePng(source) {
        if (!source) return null;
        let url;
        try {
            let image = source;
            if (source.svgStr) {
                image = new Image();
                url = URL.createObjectURL(new Blob([source.svgStr], { type: 'image/svg+xml' }));
                image.src = url;
                await image.decode();
            }
            for (const cap of [1400, 960, 640]) {
                const scale = Math.min(1, cap / Math.max(source.width, source.height));
                const canvas = document.createElement('canvas');
                canvas.width = Math.max(1, Math.floor(source.width * scale));
                canvas.height = Math.max(1, Math.floor(source.height * scale));
                canvas.getContext('2d').drawImage(image, 0, 0, canvas.width, canvas.height);
                const data = canvas.toDataURL('image/png').split(',')[1];
                if (data && data.length <= 480000) return data;
            }
            return null;
        } finally {
            if (url) URL.revokeObjectURL(url);
        }
    }

    function attachNarrowPanels(toolType) {
        const workspaceId = { diagram: 'dd-workspace', flowchart: 'fc-workspace', mindmap: 'mm-workspace', mapchart: 'map-workspace' }[toolType];
        if (!workspaceId) return;
        const workspace = document.getElementById(workspaceId);
        if (!workspace || workspace.classList.contains('studio-narrow-workspace')) return;
        workspace.classList.add('studio-narrow-workspace');
        const controls = document.createElement('div');
        controls.className = 'studio-narrow-controls';
        for (const [key, label] of [['palette', 'Tools'], ['inspector', 'Properties']]) {
            const panel = workspace.querySelector(`:scope > .dd-${key}`);
            if (!panel) continue;
            panel.id ||= `${workspaceId}-${key}`;
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'sigma-btn-secondary hd-small';
            button.textContent = label;
            button.setAttribute('aria-controls', panel.id);
            button.setAttribute('aria-expanded', 'false');
            button.addEventListener('click', () => {
                const active = workspace.dataset.narrowPanel === key ? '' : key;
                workspace.dataset.narrowPanel = active;
                for (const control of controls.children) {
                    control.setAttribute('aria-expanded', String(control.getAttribute('aria-controls') === `${workspaceId}-${active}` || (control === button && active === key)));
                }
            });
            controls.append(button);
        }
        workspace.before(controls);
    }

    window.MantisCanvasCore = {
        FONT_OPTIONS,
        uid,
        snap,
        hexToRgba,
        buildCanvasFont,
        roundRectPath,
        screenToWorld,
        worldToScreen,
        createImageCache,
        createAnimationController,
        createHistoryManager,
        bindCanvasKeyboard,
        fillBackground,
        figurePng,
        attachNarrowPanels,
    };
})();

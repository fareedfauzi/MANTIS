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

    /* ----------------------------------------------------------------------
       Studio shell: menus, side panels, focus mode and fitted view.
       Shared by the visualization studios; each keeps its own editor.
       ---------------------------------------------------------------------- */
    const STUDIO_PREFIX = { diagram: 'dd', flowchart: 'fc', mindmap: 'mm', mapchart: 'map' };
    const PANELS = {
        palette: { min: 196, max: 420, width: 244, grow: 1, label: 'left panel' },
        inspector: { min: 240, max: 460, width: 276, grow: -1, label: 'properties panel' },
    };
    const narrow = window.matchMedia('(max-width: 900px)');
    const studioWorkspace = (toolType) => document.getElementById(`${STUDIO_PREFIX[toolType]}-workspace`);

    function readLayout(toolType) {
        try { return JSON.parse(localStorage.getItem(`mantis_studio_layout_${toolType}`)) || {}; } catch { return {}; }
    }
    function writeLayout(toolType, change) {
        try { localStorage.setItem(`mantis_studio_layout_${toolType}`, JSON.stringify({ ...readLayout(toolType), ...change })); } catch { /* layout is a convenience only */ }
    }

    /** Opens or closes a side panel. On narrow screens a panel floats over the canvas, one at a time. */
    function setPanel(toolType, side, open) {
        const workspace = studioWorkspace(toolType);
        if (!workspace) return;
        if (narrow.matches) {
            if (open) workspace.dataset.narrowPanel = side;
            else if (workspace.dataset.narrowPanel === side) delete workspace.dataset.narrowPanel;
        } else {
            workspace.classList.toggle(`${side}-collapsed`, !open);
            writeLayout(toolType, { [`${side}Closed`]: !open });
        }
    }

    function attachStudioPanels(toolType) {
        const workspace = STUDIO_PREFIX[toolType] && studioWorkspace(toolType);
        if (!workspace || workspace.dataset.panels) return;
        workspace.dataset.panels = '1';
        const prefix = STUDIO_PREFIX[toolType];
        const saved = readLayout(toolType);
        for (const [side, panel] of Object.entries(PANELS)) {
            const aside = workspace.querySelector(`:scope > .dd-${side}`);
            if (!aside) continue;
            const setWidth = (value, save = true) => {
                const width = Math.round(Math.max(panel.min, Math.min(panel.max, Number(value) || panel.width)));
                workspace.style.setProperty(`--studio-${side}`, `${width}px`);
                handle.setAttribute('aria-valuenow', width);
                if (save) writeLayout(toolType, { [side]: width });
            };
            const handle = document.createElement('div');
            handle.className = `studio-resizer is-${side}`;
            handle.tabIndex = 0;
            handle.title = 'Drag to resize, double-click to reset';
            for (const [name, value] of Object.entries({ role: 'separator', 'aria-orientation': 'vertical', 'aria-label': `Resize ${panel.label}`, 'aria-valuemin': panel.min, 'aria-valuemax': panel.max })) handle.setAttribute(name, value);
            handle.addEventListener('pointerdown', (ev) => {
                ev.preventDefault();
                const from = ev.clientX;
                const width = aside.getBoundingClientRect().width;
                handle.setPointerCapture(ev.pointerId);
                const move = (e) => setWidth(width + (e.clientX - from) * panel.grow, false);
                const stop = () => {
                    handle.removeEventListener('pointermove', move);
                    writeLayout(toolType, { [side]: Number(handle.getAttribute('aria-valuenow')) });
                };
                handle.addEventListener('pointermove', move);
                handle.addEventListener('lostpointercapture', stop, { once: true });
            });
            handle.addEventListener('dblclick', () => setWidth(panel.width));
            handle.addEventListener('keydown', (ev) => {
                const step = { ArrowRight: 16, ArrowLeft: -16 }[ev.key];
                if (!step) return;
                ev.preventDefault();
                setWidth(Number(handle.getAttribute('aria-valuenow')) + step * panel.grow);
            });
            workspace.append(handle);
            setWidth(saved[side], false);
            workspace.classList.toggle(`${side}-collapsed`, Boolean(saved[`${side}Closed`]));
            document.getElementById(`${prefix}-btn-collapse-${side}`)?.addEventListener('click', () => setPanel(toolType, side, false));
            document.getElementById(`${prefix}-btn-expand-${side}`)?.addEventListener('click', () => setPanel(toolType, side, true));
        }
    }

    /** Makes every `.dd-dropdown` in a studio a menu: one open at a time, closed by choosing, clicking away or Escape. */
    function bindMenus(pane) {
        const close = (except = null) => pane.querySelectorAll('.dd-dropdown.open').forEach((menu) => {
            if (menu === except) return;
            menu.classList.remove('open');
            menu.querySelector(':scope > button').setAttribute('aria-expanded', 'false');
        });
        pane.querySelectorAll('.dd-dropdown').forEach((menu) => {
            const button = menu.querySelector(':scope > button');
            button.setAttribute('aria-expanded', 'false');
            button.addEventListener('click', () => {
                close(menu);
                button.setAttribute('aria-expanded', String(menu.classList.toggle('open')));
            });
        });
        document.addEventListener('click', (ev) => {
            if (!ev.target.closest('.dd-dropdown') || ev.target.closest('.dd-dropdown-item')) close();
        });
        pane.addEventListener('keydown', (ev) => {
            const menu = ev.key === 'Escape' && pane.querySelector('.dd-dropdown.open');
            if (!menu) return;
            ev.preventDefault();
            close();
            menu.querySelector(':scope > button').focus();
        });
    }

    /** Focus mode hides the MANTIS sidebar and header while a studio is open. */
    function setFocusMode(on) {
        document.body.classList.toggle('studio-focus', on);
        document.querySelectorAll('.studio-focus-btn').forEach((button) => {
            button.setAttribute('aria-pressed', String(on));
            button.title = on ? 'Leave focus mode (Esc)' : 'Focus mode: hide the MANTIS sidebar and header';
        });
    }
    function attachFocusButton(container) {
        if (container.querySelector('.studio-focus-btn')) return;
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'mviz-ws-btn studio-focus-btn';
        button.innerHTML = '<span class="material-symbols-outlined ms-sm" aria-hidden="true">open_in_full</span><span>Focus</span>';
        button.setAttribute('aria-label', 'Focus mode');
        button.addEventListener('click', () => setFocusMode(!document.body.classList.contains('studio-focus')));
        container.append(button);
        setFocusMode(document.body.classList.contains('studio-focus'));
    }
    document.addEventListener('keydown', (ev) => {
        const open = ev.key === 'Escape' && !ev.defaultPrevented && document.querySelectorAll('.map-pop.open, .mmd-pop.open, .mmd-tbtn.open');
        if (open?.length) {
            ev.preventDefault();
            open.forEach((el) => el.classList.remove('open'));
        }
        if (ev.key !== 'Escape' || ev.defaultPrevented || !document.body.classList.contains('studio-focus')) return;
        if (ev.target.closest?.('input, textarea, select') || [...document.querySelectorAll('[aria-modal="true"]')].some((el) => el.checkVisibility({ visibilityProperty: true }))) return;
        // An editor may use this Esc first, to clear its selection.
        setTimeout(() => { if (!ev.defaultPrevented) setFocusMode(false); });
    });

    /**
     * Keeps a studio's view sensible when its canvas changes size: the diagram is fitted
     * until the user pans or zooms, afterwards their position on screen is kept.
     */
    function keepView(surface, { state, fit, render }) {
        let last = null;
        new ResizeObserver(() => {
            const box = surface.getBoundingClientRect();
            if (!box.width || !box.height) return;
            if (!state.userMoved) fit();
            else {
                if (last) {
                    state.panX += last.left - box.left;
                    state.panY += last.top - box.top;
                }
                render();
            }
            last = box;
        }).observe(surface);
    }

    /** Zooms around the middle of the canvas and remembers that the user chose this view. */
    function zoomBy(surface, state, factor, min, max) {
        const box = surface.getBoundingClientRect();
        const next = Math.max(min, Math.min(max, state.zoom * factor));
        state.panX = box.width / 2 - (box.width / 2 - state.panX) * (next / state.zoom);
        state.panY = box.height / 2 - (box.height / 2 - state.panY) * (next / state.zoom);
        state.zoom = next;
        state.userMoved = true;
    }

    /** Saves one undo step for each field the user edits, taken before the first change is applied. */
    function trackFieldEdits(root, pushHistory) {
        let field = null;
        root.addEventListener('input', (ev) => {
            const el = ev.target;
            if (el === field || el.dataset.noHistory !== undefined || !el.matches('textarea, input:not([type="checkbox"]):not([type="radio"]):not([type="file"])')) return;
            field = el;
            pushHistory();
        }, true);
        root.addEventListener('focusout', () => { field = null; });
    }

    const icon = (name) => `<span class="material-symbols-outlined" aria-hidden="true">${name}</span>`;

    /** The one Export menu of a canvas editor. `project` lists [format, label, description] rows. */
    function exportMenuHtml(prefix, theme, project) {
        const item = (id, name, label, sub) => `<button type="button" class="dd-dropdown-item" data-studio-export="${id}">${icon(name)}<span>${label}<small>${sub}</small></span></button>`;
        return `
            <div class="dd-dropdown" id="${prefix}-export-dropdown">
                <button type="button" class="dd-btn dd-btn-surface" id="${prefix}-btn-export" title="Export image or project file" aria-label="Export">
                    ${icon('download')}<span class="dd-btn-label">Export</span>${icon('keyboard_arrow_down')}
                </button>
                <div class="dd-dropdown-menu">
                    <div class="dd-dropdown-sec">Image background</div>
                    <div class="dd-segment" role="radiogroup" aria-label="Image background">
                        ${[['dark', 'Dark'], ['white', 'White'], ['transparent', 'Transparent']].map(([id, label]) => `
                            <button type="button" role="radio" data-studio-bg="${id}" aria-checked="${id === theme}"><span class="dd-dot-swatch dd-dot-${id}"></span>${label}</button>`).join('')}
                    </div>
                    <div class="dd-dropdown-sec">Image</div>
                    ${item('png', 'image', 'PNG', 'High-resolution picture')}
                    ${item('svg', 'polyline', 'SVG', 'Scalable vector file')}
                    ${item('copy', 'content_copy', 'Copy as PNG', 'Paste into a report or chat')}
                    <div class="dd-dropdown-sec">Editable project</div>
                    ${project.map(([id, label, sub]) => item(id, id === 'json' ? 'code' : 'save_alt', label, sub)).join('')}
                </div>
            </div>`;
    }
    /** Reads a project file. `pick` finds the drawing in it. Says what is wrong in words, and nothing on the canvas has changed by then. */
    function readProject(text, name, pick) {
        let drawing = null;
        try { drawing = pick(JSON.parse(text)); } catch (_) { /* no JSON or another structure */ }
        const lists = ['nodes', 'zones', 'edges', 'notes'].filter((key) => drawing?.[key] !== undefined);
        const sound = (key) => Array.isArray(drawing[key]) && drawing[key].every((item) => item && typeof item === 'object');
        if (!lists.some((key) => key === 'nodes' || key === 'zones') || !lists.every(sound)) throw new Error(`this file is damaged or not a ${name} project`);
        return drawing;
    }

    function bindExportMenu(prefix, actions) {
        const menu = document.getElementById(`${prefix}-export-dropdown`);
        const choices = [...menu.querySelectorAll('[data-studio-bg]')];
        choices.forEach((button) => button.addEventListener('click', () => {
            choices.forEach((other) => other.setAttribute('aria-checked', String(other === button)));
        }));
        menu.querySelectorAll('[data-studio-export]').forEach((button) => button.addEventListener('click', () => {
            actions[button.dataset.studioExport](choices.find((c) => c.getAttribute('aria-checked') === 'true').dataset.studioBg);
        }));
    }

    async function copyCanvasPng(canvas) {
        if (!navigator.clipboard?.write || typeof ClipboardItem === 'undefined') throw new Error('this browser does not allow copying images here');
        const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
        await navigator.clipboard.write([new ClipboardItem({ 'image/png': blob })]);
    }

    const ALIGN = {
        left: ['Align left', '<path d="M2 1v14"/><path d="M5 4h9M5 11h5" stroke-width="3"/>'],
        centerX: ['Align centers horizontally', '<path d="M8 1v14"/><path d="M3 4h10M5 11h6" stroke-width="3"/>'],
        right: ['Align right', '<path d="M14 1v14"/><path d="M2 4h9M6 11h5" stroke-width="3"/>'],
        top: ['Align top', '<path d="M1 2h14"/><path d="M4 5v9M11 5v5" stroke-width="3"/>'],
        centerY: ['Align centers vertically', '<path d="M1 8h14"/><path d="M4 3v10M11 5v6" stroke-width="3"/>'],
        bottom: ['Align bottom', '<path d="M1 14h14"/><path d="M4 2v9M11 6v5" stroke-width="3"/>'],
        spaceX: ['Space evenly across', '<path d="M2 1v14M14 1v14"/><path d="M8 4v8" stroke-width="3"/>'],
        spaceY: ['Space evenly down', '<path d="M1 2h14M1 14h14"/><path d="M4 8h8" stroke-width="3"/>'],
    };
    const alignButtonsHtml = (count) => `<div class="dd-align-row">${Object.entries(ALIGN).map(([id, [label, path]]) => `
        <button type="button" class="dd-style-toggle" data-studio-align="${id}" title="${label}${id.startsWith('space') && count < 3 ? ' (select three or more)' : ''}" aria-label="${label}" ${id.startsWith('space') && count < 3 ? 'disabled' : ''}><svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.2" aria-hidden="true">${path}</svg></button>`).join('')}</div>`;

    /** Aligns or spaces nodes whose x/y are their centres. */
    function alignNodes(nodes, getSize, how) {
        const axis = ['left', 'centerX', 'right', 'spaceX'].includes(how) ? 'x' : 'y';
        const side = axis === 'x' ? 'w' : 'h';
        const box = nodes.map((node) => ({ node, half: getSize(node)[side] / 2 }));
        if (how.startsWith('space')) {
            box.sort((a, b) => a.node[axis] - b.node[axis]);
            const [first, last] = [box[0].node[axis], box[box.length - 1].node[axis]];
            box.forEach(({ node }, i) => { node[axis] = Math.round(first + ((last - first) * i) / (box.length - 1)); });
            return;
        }
        const low = Math.min(...box.map(({ node, half }) => node[axis] - half));
        const high = Math.max(...box.map(({ node, half }) => node[axis] + half));
        box.forEach(({ node, half }) => {
            node[axis] = Math.round({ left: low + half, top: low + half, right: high - half, bottom: high - half }[how] ?? (low + high) / 2);
        });
    }

    /** Properties for several selected nodes. A field the nodes do not share shows "Mixed". */
    function multiInspectorHtml(prefix, nodes, { swatches, fontOptions, statuses, actions }) {
        const shared = (read) => (nodes.every((n) => read(n) === read(nodes[0])) ? read(nodes[0]) : undefined);
        const font = shared((n) => n.fontFamily || 'default');
        const status = shared((n) => n.status || 'none');
        const mixed = (value) => (value === undefined ? '<option value="" selected disabled>Mixed</option>' : '');
        const row = (id, label, control) => `
            <div class="dd-insp-row"><label for="${prefix}-multi-${id}">${label}</label><div class="dd-insp-row-control">${control}</div></div>`;
        return `
            <div class="dd-insp-section">
                <div class="dd-insp-sec-title">Arrange</div>
                ${alignButtonsHtml(nodes.length)}
            </div>
            <div class="dd-insp-section">
                <div class="dd-insp-sec-title">Color</div>
                ${swatches(shared((n) => n.color) || '', 'node-color')}
            </div>
            <div class="dd-insp-section">
                <div class="dd-insp-sec-title">${statuses ? 'Text and status' : 'Text'}</div>
                ${row('font', 'Font', `<select id="${prefix}-multi-font">${mixed(font)}${fontOptions(font === undefined ? 'mixed' : font, true)}</select>`)}
                ${row('size', 'Size', `<input type="number" id="${prefix}-multi-size" min="8" max="42" step="1" placeholder="Mixed" value="${shared((n) => Number(n.fontSize) || 12) ?? ''}">`)}
                ${statuses ? row('status', 'Status', `<select id="${prefix}-multi-status">${mixed(status)}${statuses(status)}</select>`) : ''}
            </div>
            ${actions(`Delete ${nodes.length}`)}`;
    }
    function bindMultiInspector(prefix, nodes, { getSize, pushHistory, changed }) {
        const field = (id, event, apply) => document.getElementById(`${prefix}-multi-${id}`)?.addEventListener(event, (ev) => {
            if (event === 'change') pushHistory(); // typed fields are covered by trackFieldEdits
            nodes.forEach((n) => apply(n, ev.target.value));
            changed();
        });
        field('font', 'change', (n, value) => { n.fontFamily = value; });
        field('status', 'change', (n, value) => { n.status = value; });
        field('size', 'input', (n, value) => { if (Number(value) >= 8) n.fontSize = Math.min(48, Number(value)); });
        document.querySelectorAll(`#${prefix}-inspector-body [data-studio-align]`).forEach((button) => button.addEventListener('click', () => {
            pushHistory();
            alignNodes(nodes, getSize, button.dataset.studioAlign);
            changed();
        }));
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
        attachStudioPanels,
        setPanel,
        bindMenus,
        attachFocusButton,
        keepView,
        zoomBy,
        trackFieldEdits,
        exportMenuHtml,
        bindExportMenu,
        readProject,
        copyCanvasPng,
        multiInspectorHtml,
        bindMultiInspector,
    };
})();

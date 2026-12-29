/*
 * MANTIS charts: the one place that draws dashboard charts (Chart.js) and their legends,
 * tooltips, loading, empty and error states. Colours are the --chart-* tokens in dashboard-charts.css.
 * Every chart shows live data. Usage: window.MantisCharts.bar(container, { labels, datasets, ... })
 */
(function () {
    'use strict';

    const FONT = "'Plus Jakarta Sans', system-ui, sans-serif";
    const token = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    const PALETTE = Array.from({ length: 8 }, (_, i) => token(`--chart-${i + 1}`));
    const NEUTRAL = token('--chart-neutral');
    const INK = token('--chart-ink'), INK_MUTED = token('--chart-ink-muted'), GRID = token('--chart-grid'), SURFACE = token('--chart-surface');
    const registry = new WeakMap();

    const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const number = v => Number(v) || 0;
    const compact = v => new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 }).format(number(v));
    const full = v => number(v).toLocaleString('en');
    const percent = (v, total) => { const p = total ? number(v) / total * 100 : 0; return p > 0 && p < 0.1 ? '<0.1%' : `${p.toFixed(p >= 10 || p === 0 ? 0 : 1)}%`; };
    const isOther = label => /^(unknown|other|not identified|not stated)\b/i.test(label);
    /** "2026-12-03" as "Dec 3" and "2026-12" as "Dec 2026". Other labels stay as they are. */
    function dateLabel(value, long = false) {
        const m = /^(\d{4})-(\d{2})(?:-(\d{2}))?$/.exec(value);
        if (!m) return String(value);
        const date = new Date(Date.UTC(m[1], m[2] - 1, m[3] || 1));
        return date.toLocaleDateString('en', { timeZone: 'UTC', month: 'short', ...(m[3] ? { day: 'numeric' } : {}), ...(long || !m[3] ? { year: 'numeric' } : {}) });
    }
    /** Every day from the first to the last, so that days without records are drawn as zero. */
    function dayRange(from, to) {
        const days = [];
        for (let t = Date.parse(from); t <= Date.parse(to) && days.length < 3700; t += 864e5) days.push(new Date(t).toISOString().slice(0, 10));
        return days;
    }

    if (window.Chart) {
        Object.assign(Chart.defaults.font, { family: FONT, size: 12 });
        Chart.defaults.color = INK_MUTED;
        Object.assign(Chart.defaults.plugins.tooltip, {
            backgroundColor: token('--chart-tooltip'), borderColor: token('--chart-tooltip-border'), borderWidth: 1, cornerRadius: 8, padding: 10, caretSize: 0, caretPadding: 10,
            titleColor: INK, bodyColor: INK, footerColor: INK_MUTED, titleFont: { family: FONT, weight: '600', size: 12 }, bodyFont: { family: FONT, size: 12 }, footerFont: { family: FONT, weight: '400', size: 12 },
            usePointStyle: true, boxWidth: 8, boxHeight: 8, boxPadding: 6,
        });
        // Canvas text does not wait for web fonts.
        document.fonts?.load(`12px ${FONT}`).then(() => Object.values(Chart.instances).forEach(c => c.update('none'))).catch(() => {});
    }

    // ---- States ----
    function destroy(container) {
        registry.get(container)?.destroy();
        registry.delete(container);
        // Charts whose page has been redrawn.
        if (window.Chart) Object.values(Chart.instances).forEach(c => { if (!c.canvas?.isConnected) c.destroy(); });
        container.classList.remove('dc-filled');
        container.innerHTML = '';
    }
    function message(container, glyph, title, text = '', action = '') {
        destroy(container);
        container.innerHTML = `<div class="dc-empty"><span class="material-symbols-outlined ${glyph === 'progress_activity' ? 'mantis-spin' : ''}" aria-hidden="true">${glyph}</span><div><strong>${esc(title)}</strong>${text ? `<p>${esc(text)}</p>` : ''}</div>${action}</div>`;
    }
    const loading = (container, text = 'Loading chart') => { if (!registry.has(container)) message(container, 'progress_activity', text); };
    const error = (container, text = '') => message(container, 'error', 'The chart could not be loaded', text);
    const empty = (container, title, text, action) => message(container, 'bar_chart', title, text, action);

    // ---- Drawing ----
    const valueLabels = {
        id: 'mantisValues',
        afterDatasetsDraw(chart, _, options) {
            if (!options.show) return;
            const { ctx } = chart;
            ctx.save();
            Object.assign(ctx, { font: `500 12px ${FONT}`, fillStyle: INK, textAlign: 'left', textBaseline: 'middle' });
            chart.data.datasets.forEach((d, i) => chart.getDatasetMeta(i).data.forEach((el, j) => ctx.fillText(compact(d.data[j]), el.x + 7, el.y)));
            ctx.restore();
        },
    };
    const crosshair = {
        id: 'mantisCrosshair',
        beforeDatasetsDraw(chart, _, options) {
            const active = options.show && chart.getActiveElements()[0];
            if (!active) return;
            const { ctx, chartArea } = chart;
            ctx.save();
            ctx.strokeStyle = token('--chart-tooltip-border');
            ctx.beginPath(); ctx.moveTo(active.element.x, chartArea.top); ctx.lineTo(active.element.x, chartArea.bottom); ctx.stroke();
            ctx.restore();
        },
    };

    function mount(container, { type, data, options, height, legend = '', side = false, summary, onSelect }) {
        if (!window.Chart) { error(container, 'The chart library did not load.'); return null; }
        destroy(container);
        container.classList.add('dc-filled');
        container.innerHTML = `<div class="${side ? 'dc-split' : ''}">${side ? '' : legend}<div class="dc-plot" style="height:${height}px"><canvas role="img" tabindex="0" aria-label="${esc(summary)}"></canvas></div>${side ? legend : ''}</div>`;
        const canvas = container.querySelector('canvas');
        if (onSelect) {
            options.onClick = (_, active) => { if (active.length) onSelect(active[0].index); };
            options.onHover = (_, active) => { canvas.style.cursor = active.length ? 'pointer' : 'default'; };
        }
        const chart = new window.Chart(canvas, { type, data, options: { responsive: true, maintainAspectRatio: false, animation: false, ...options }, plugins: [valueLabels, crosshair] });
        registry.set(container, chart);
        // Arrow keys read the values that the pointer shows on hover.
        let at = -1;
        canvas.addEventListener('keydown', event => {
            const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[event.key];
            if (event.key === 'Enter' && at >= 0 && onSelect) return onSelect(at);
            if (!step) return;
            event.preventDefault();
            at = Math.max(0, Math.min(data.labels.length - 1, at + step));
            const active = data.datasets.map((_, datasetIndex) => ({ datasetIndex, index: at }));
            chart.setActiveElements(active);
            chart.tooltip.setActiveElements(active, { x: 0, y: 0 });
            chart.update('none');
        });
        canvas.addEventListener('blur', () => { at = -1; chart.setActiveElements([]); chart.tooltip.setActiveElements([], { x: 0, y: 0 }); chart.update('none'); });
        return chart;
    }

    const seriesTotal = d => d.data.reduce((a, b) => a + number(b), 0);
    const legendHtml = items => `<ul class="dc-legend">${items.map(i => `<li><i style="background:${i.color}"></i><span>${esc(i.label)}</span><b>${compact(i.value)}</b>${i.share ? `<em>${i.share}</em>` : ''}</li>`).join('')}</ul>`;
    const plotHeight = container => container.classList.contains('dc-tall') ? 260 : container.classList.contains('dc-short') ? 170 : 220;
    const summarize = (labels, datasets) => datasets.map(d => `${d.label || 'Values'}: ${labels.slice(0, 40).map((l, i) => `${l} ${d.data[i] === null ? 'no data' : full(d.data[i])}`).join(', ')}${labels.length > 40 ? ` and ${labels.length - 40} more` : ''}`).join('. ');

    /** More series than colours cannot be told apart, so the smallest ones are summed as "Other". */
    function prepare(datasets, max = 7) {
        let sets = datasets.filter(d => datasets.length === 1 || seriesTotal(d) > 0);
        if (sets.length > max) {
            sets = [...sets].sort((a, b) => seriesTotal(b) - seriesTotal(a));
            const rest = sets.slice(max - 1);
            sets = [...sets.slice(0, max - 1), { label: `Other (${rest.length})`, data: rest[0].data.map((_, i) => rest.reduce((sum, d) => sum + number(d.data[i]), 0)) }];
        }
        let slot = 0;
        return sets.map(d => ({ ...d, color: d.color || (isOther(d.label || '') ? NEUTRAL : PALETTE[slot++ % PALETTE.length]) }));
    }
    const tooltip = (labels, stacked) => ({
        callbacks: {
            title: items => items.length ? dateLabel(String(labels[items[0].dataIndex]), true) : '',
            label: item => `${item.dataset.label}: ${full(item.raw)}`,
            ...(stacked ? { footer: items => `Total: ${full(items.reduce((sum, i) => sum + number(i.raw), 0))}` } : {}),
        },
        ...(stacked ? { filter: item => number(item.raw) > 0, itemSort: (a, b) => b.raw - a.raw } : {}),
    });
    const valueAxis = stacked => ({ stacked, beginAtZero: true, border: { display: false }, grid: { color: GRID, drawTicks: false }, ticks: { padding: 8, maxTicksLimit: 5, precision: 0, callback: compact } });
    const labelAxis = (labels, stacked) => ({ stacked, border: { display: false }, grid: { display: false }, ticks: { padding: 4, ...(labels.every(l => String(l).length < 5) ? { maxRotation: 90, autoSkipPadding: 2, font: { size: 11 } } : { maxRotation: 0, autoSkipPadding: 18 }), autoSkip: true, callback: (_, i) => dateLabel(String(labels[i])) } });

    function bar(container, { labels, datasets, horizontal = false, stacked = false, emptyText = 'No data for this period', emptyDetail = '', onSelect }) {
        const sets = prepare(datasets);
        if (!labels.length || !sets.some(seriesTotal)) return empty(container, emptyText, emptyDetail);
        const several = sets.length > 1;
        const shorten = text => text.length > 26 ? `${text.slice(0, 25)}…` : text;
        const data = { labels, datasets: sets.map(d => ({
            label: d.label || 'Count', data: d.data, backgroundColor: d.colors || d.color, hoverBackgroundColor: d.colors || d.color,
            borderRadius: stacked ? 2 : 4, borderSkipped: stacked ? false : 'start', borderColor: SURFACE, borderWidth: stacked ? 1 : 0,
            maxBarThickness: horizontal ? 14 : 28, categoryPercentage: several && !stacked ? 0.7 : 0.8, barPercentage: 0.86,
        })) };
        const scales = horizontal
            ? { x: { stacked, display: false, beginAtZero: true }, y: { stacked, border: { display: false }, grid: { display: false }, ticks: { padding: 8, color: INK, autoSkip: false, callback: (_, i) => shorten(String(labels[i])) } } }
            : { x: labelAxis(labels, stacked), y: valueAxis(stacked) };
        return mount(container, {
            type: 'bar', data, onSelect, summary: summarize(labels, sets), height: horizontal ? labels.length * (several && !stacked ? 40 : 30) + 8 : plotHeight(container),
            legend: several ? legendHtml(sets.map(d => ({ label: d.label, color: d.color, value: seriesTotal(d) }))) : '',
            options: { indexAxis: horizontal ? 'y' : 'x', scales, layout: { padding: { right: horizontal ? 48 : 0, top: horizontal ? 0 : 6 } }, interaction: { mode: 'index', intersect: false, axis: horizontal ? 'y' : 'x' },
                plugins: { legend: { display: false }, tooltip: tooltip(labels, stacked), mantisValues: { show: horizontal && !stacked } } },
        });
    }

    /**
     * A null value is a day without data. With `gaps` a dashed line joins the days around it and every
     * known day has a marker. Without it the line is interrupted, and a day that stands alone is a point.
     */
    function line(container, { labels, datasets, gaps = false, emptyText = 'No data for this period', emptyDetail = '', onSelect }) {
        const sets = prepare(datasets);
        const known = v => v !== null && v !== undefined;
        if (!labels.length || !sets.some(d => gaps ? d.data.some(known) : seriesTotal(d))) return empty(container, emptyText, emptyDetail);
        const single = sets.length === 1, skips = c => c.p0.skip || c.p1.skip;
        const radius = data => data.map((v, i) => !known(v) ? 0 : !known(data[i - 1]) && !known(data[i + 1]) ? 4 : gaps && data.filter(known).length <= 31 ? 3 : 0);
        const data = { labels, datasets: sets.map(d => ({
            label: d.label || 'Count', data: d.data, borderColor: d.color, borderWidth: 2, tension: 0, fill: single, backgroundColor: single ? `${d.color}1a` : d.color,
            pointRadius: radius(d.data), pointHoverRadius: 5, pointBackgroundColor: d.color, pointHoverBorderColor: SURFACE, pointHoverBorderWidth: 2, pointHitRadius: 12,
            ...(gaps ? { spanGaps: true, segment: { borderDash: c => skips(c) ? [4, 4] : undefined, backgroundColor: c => skips(c) ? 'transparent' : undefined } } : {}),
        })) };
        return mount(container, {
            type: 'line', data, onSelect, height: plotHeight(container), summary: summarize(labels, sets), legend: single ? '' : legendHtml(sets.map(d => ({ label: d.label, color: d.color, value: seriesTotal(d) }))),
            options: { scales: { x: { ...labelAxis(labels), offset: labels.length === 1 }, y: valueAxis() }, layout: { padding: { top: 6 } }, interaction: { mode: 'index', intersect: false }, plugins: { legend: { display: false }, tooltip: tooltip(labels), mantisCrosshair: { show: true } } },
        });
    }

    /** Parts of a whole. One category is a sentence, not a chart; the smallest of many become "Other". */
    function doughnut(container, { labels, values, noun = 'records', emptyText = 'No data', emptyDetail = '', onSelect }) {
        let rows = labels.map((label, index) => ({ label: String(label), value: number(values[index]), index })).filter(r => r.value > 0);
        if (!rows.length) return empty(container, emptyText, emptyDetail);
        const total = rows.reduce((sum, r) => sum + r.value, 0);
        if (rows.length === 1) {
            destroy(container);
            container.classList.add('dc-filled');
            container.innerHTML = `<div class="dc-single"><strong>${full(total)}</strong><span>${esc(noun)}, all ${esc(rows[0].label)}</span></div>`;
            return null;
        }
        rows.sort((a, b) => isOther(a.label) - isOther(b.label) || b.value - a.value);
        // What is not known stays visible. Only named categories are summed.
        const named = rows.filter(r => !isOther(r.label)), unknown = rows.filter(r => isOther(r.label));
        if (named.length > 7) {
            const rest = named.slice(6);
            rows = [...named.slice(0, 6), { label: `Other (${rest.length})`, value: rest.reduce((sum, r) => sum + r.value, 0), index: -1 }, ...unknown];
        }
        let slot = 0;
        rows.forEach(r => { r.color = !isOther(r.label) ? PALETTE[slot++] : /^other/i.test(r.label) ? token('--chart-other') : NEUTRAL; });
        const chart = mount(container, {
            type: 'doughnut', side: true, height: 176, data: { labels: rows.map(r => r.label), datasets: [{ label: noun, data: rows.map(r => r.value), backgroundColor: rows.map(r => r.color), borderColor: SURFACE, borderWidth: 2, borderRadius: 3, hoverOffset: 0 }] },
            legend: legendHtml(rows.map(r => ({ ...r, share: percent(r.value, total) }))), summary: `${full(total)} ${noun}. ${rows.map(r => `${r.label} ${full(r.value)}, ${percent(r.value, total)}`).join('. ')}`,
            onSelect: onSelect && (i => { if (rows[i].index >= 0) onSelect(rows[i].index); }),
            options: { cutout: '72%', plugins: { legend: { display: false }, tooltip: { callbacks: { title: items => items[0]?.label || '', label: item => `${full(item.raw)} ${noun} (${percent(item.raw, total)})` } } } },
        });
        if (chart) chart.canvas.insertAdjacentHTML('afterend', `<div class="dc-center" aria-hidden="true"><strong>${compact(total)}</strong><span>${esc(noun)}</span></div>`);
        return chart;
    }

    // ---- World map ----
    // One blue from dark (few) to light (many). Countries without a record stay neutral.
    const MAP_STEPS = ['#1c3f66', '#22609c', '#2f82cf', '#62a8ea', '#a9d2f8'];
    /** rows: [{ country_code, name, count }]. `total` is the denominator of the percentages. */
    async function worldMap(container, { rows, noun, total, selected = '', emptyNote = 'No record', onSelect }) {
        loading(container);
        try { await window.ensureWorldMapData(); } catch { return error(container, 'The world map could not be loaded.'); }
        if (!container.isConnected) return;
        const known = new Map(rows.filter(r => r.country_code).map(r => [r.country_code, r])), max = Math.max(0, ...[...known.values()].map(r => r.count));
        if (!max) return empty(container, 'No country is known for this period');
        // Limits grow by a constant factor, because a few countries have most records.
        const limits = [...new Set(MAP_STEPS.map((_, i) => Math.max(1, Math.ceil(max ** ((i + 1) / MAP_STEPS.length)))))];
        const color = n => MAP_STEPS[Math.round(limits.findIndex(l => n <= l) * (MAP_STEPS.length - 1) / Math.max(1, limits.length - 1))];
        const map = window.WORLD_MAP_DATA;
        container.className = 'dc-map';
        container.innerHTML = `<div class="dc-map-plot"><svg viewBox="${esc(map.viewBox)}" role="group" aria-label="World map of ${esc(noun)}">${map.locations.map(l => {
            const code = String(l.id).toUpperCase(), r = known.get(code);
            return `<path d="${esc(l.path)}" data-code="${esc(code)}" data-name="${esc(r?.name || l.name)}" fill="${r ? color(r.count) : '#1b2536'}" class="${r ? 'has' : ''} ${selected === code ? 'selected' : ''}" ${r ? `tabindex="0" role="button" aria-label="${esc(r.name)}, ${full(r.count)} ${esc(noun)}"` : ''}></path>`;
        }).join('')}</svg><div class="dc-map-tip" hidden></div></div>
            <ul class="dc-map-legend"><li><i style="background:#1b2536"></i>${esc(emptyNote)}</li>${limits.map((l, i) => { const from = i ? limits[i - 1] + 1 : 1; return `<li><i style="background:${color(l)}"></i>${from === l ? full(l) : `${full(from)} to ${full(l)}`}</li>`; }).join('')}</ul>`;
        const tip = container.querySelector('.dc-map-tip'), plot = container.querySelector('.dc-map-plot');
        const show = (el, x, y) => {
            const r = known.get(el.dataset.code), box = plot.getBoundingClientRect();
            tip.innerHTML = `<strong>${window.MantisUtils.country(el.dataset.name, el.dataset.code)}</strong><span>${r ? `${full(r.count)} ${esc(noun)}, ${percent(r.count, total)}` : esc(emptyNote)}</span>`;
            tip.hidden = false;
            tip.style.left = `${Math.max(0, Math.min(x - box.left + 14, box.width - tip.offsetWidth))}px`;
            tip.style.top = `${Math.max(0, y - box.top - tip.offsetHeight - 10)}px`;
        };
        plot.addEventListener('mousemove', event => { const el = event.target.closest('path'); if (el) show(el, event.clientX, event.clientY); else tip.hidden = true; });
        plot.addEventListener('mouseleave', () => { tip.hidden = true; });
        plot.addEventListener('focusin', event => { const box = event.target.getBoundingClientRect(); show(event.target, box.right, box.top); });
        plot.addEventListener('focusout', () => { tip.hidden = true; });
        const choose = event => { const code = event.target.closest('path.has')?.dataset.code; if (code && onSelect) onSelect(code); };
        plot.addEventListener('click', choose);
        plot.addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); choose(event); } });
    }

    window.MantisCharts = { worldMap, bar, line, doughnut, loading, error, empty, destroy, esc, compact, dayRange, dateLabel, PALETTE, NEUTRAL,
        SEVERITY: { critical: token('--chart-critical'), high: token('--chart-high'), medium: token('--chart-medium'), low: token('--chart-low'), informational: NEUTRAL } };
})();

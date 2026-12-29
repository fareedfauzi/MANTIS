// Home: starts an IOC lookup, opens the main modules and lists recent investigations.
// It has no data of its own. Lookups come from ioc-history.js, everything else from the APIs of its module.
(() => {
    'use strict';
    const LIMIT = 5;
    const $ = id => document.getElementById(id);
    const U = window.MantisUtils;
    const goTo = tab => document.querySelector(`.nav-item[data-tab="${tab}"]`)?.click();
    const pane = $('mantis-home-pane');
    const visible = () => pane.style.display !== 'none';

    // ---- Recent investigations ----
    /** Each source gives its newest entries. Opening one shows what was saved and asks no provider. */
    const SOURCES = [
        {
            load: async () => (await window.IocHistory.list()).filter(entry => entry.type !== 'infra').slice(0, LIMIT)
                .map(entry => ({ icon: 'search', kind: 'IOC Lookup', name: entry.q, mono: entry.type !== 'keyword', time: entry.t, open: () => window.IocHistory.openEntry(entry) })),
        },
        {
            load: async () => (await U.getJson(`/api/infra-hunts/investigations?limit=${LIMIT}`)).items
                .map(item => ({ icon: 'track_changes', kind: 'Infrastructure', name: item.title || item.seed, mono: !item.title, time: item.latest_stage_at || item.started_at, open: () => { goTo('infra'); return window.InfraInvestigations.restore(item.id); } })),
        },
        {
            load: async () => (await U.getJson(`/api/binary-lab/jobs?limit=${LIMIT}`)).jobs
                .map(job => ({ icon: 'memory', kind: 'Malware Analysis', name: job.samples?.[0]?.name || 'Analysis', time: job.finished_at || job.created_at || job.started_at,
                    open: () => { goTo('binary-lab'); return window.openBinaryLabJob(job.job_id, 0, { label: 'Back to Home', go: () => window.showHomePage() }); } })),
        },
        {
            load: async () => (await U.getJson(`/api/ti/cases?limit=${LIMIT}&sort=updated`)).items
                .map(item => ({ icon: 'folder_managed', kind: 'Case', name: item.name, time: item.updated_at || item.created_at, open: () => window.tiCases.openCase(item.id) })),
        },
    ];
    let request = 0, rows = [];

    function relativeTime(time) {
        const seconds = Math.round((time - Date.now()) / 1000);
        if (seconds > -60) return 'Just now';
        const format = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
        for (const [unit, size] of [['year', 31536000], ['month', 2592000], ['week', 604800], ['day', 86400], ['hour', 3600], ['minute', 60]]) {
            if (-seconds >= size) return format.format(Math.trunc(seconds / size), unit);
        }
    }
    function draw(note = '') {
        $('home-recent-list').innerHTML = rows.length ? `<ul>${rows.map((row, i) => `<li><button type="button" class="home-recent-row" data-recent="${i}">
                ${U.icon(row.icon)}<span class="home-recent-name${row.mono ? ' hd-mono' : ''}" title="${U.escapeHtml(row.name)}">${U.escapeHtml(row.name)}</span>
                <span class="home-recent-kind">${row.kind}</span><time datetime="${new Date(row.time).toISOString()}" title="${U.escapeHtml(U.formatDate(row.time / 1000))}">${relativeTime(row.time)}</time></button></li>`).join('')}</ul>`
            : note ? '' : '<p class="home-recent-empty">No investigations yet. Your lookups, infrastructure investigations, analysis jobs and cases appear here.</p>';
        if (note) $('home-recent-list').insertAdjacentHTML('beforeend', `<p class="home-recent-empty">${note} <button type="button" class="ti-linkbtn" data-recent-retry>Try Again</button></p>`);
    }
    async function loadRecent() {
        const user = window.MantisAuth?.getUser(), mine = ++request;
        if (!user) return; // before the sign-in it is not known whose history to show. mantis:user-ready calls this again.
        const answers = await Promise.allSettled(SOURCES.map(source => source.load()));
        if (mine !== request) return;
        if (answers.some(answer => answer.reason?.status === 401)) { clear(); return; }
        rows = answers.flatMap(answer => answer.value || []).map(row => ({ ...row, time: new Date(row.time).getTime() })).filter(row => Number.isFinite(row.time))
            .sort((a, b) => b.time - a.time).slice(0, LIMIT);
        const failed = answers.filter(answer => answer.status === 'rejected');
        failed.forEach(answer => console.warn('Recent investigations:', answer.reason));
        draw(failed.length === SOURCES.length ? 'The recent investigations could not be loaded.' : failed.length ? 'Some recent investigations could not be loaded.' : '');
    }
    function clear() {
        request += 1;
        rows = [];
        $('home-recent-list').innerHTML = '';
    }

    // ---- Background: drifting particles and the globe ----
    let frame = 0;
    const still = window.matchMedia('(prefers-reduced-motion: reduce)');
    const particles = Array.from({ length: 35 }, () => ({ x: Math.random(), y: Math.random(), vx: (Math.random() - 0.5) * 0.2, vy: -Math.random() * 0.3 - 0.08, size: Math.random() * 1.3 + 0.4, alpha: Math.random() * 0.35 + 0.1 }));
    const onSphere = (lat, lon) => { const a = lat * Math.PI / 180, b = lon * Math.PI / 180; return { x: Math.cos(a) * Math.sin(b), y: Math.sin(a), z: Math.cos(a) * Math.cos(b) }; };
    const dots = [];
    for (let lat = -75; lat <= 75; lat += 15) {
        const count = Math.max(12, Math.round(38 * Math.cos(lat * Math.PI / 180)));
        for (let i = 0; i < count; i++) dots.push(onSphere(lat, i * 360 / count));
    }
    const nodes = [[40, -74], [51, 0], [35, 139], [1.3, 103.8], [-33.8, 151.2], [-23.5, -46.6]].map(([lat, lon], i) => ({ ...onSphere(lat, lon), phase: i }));
    let turn = 0;

    /** The drawing area in CSS pixels, sized to the element. */
    function area(canvas) {
        const w = canvas.clientWidth, h = canvas.clientHeight, ratio = window.devicePixelRatio || 1, ctx = canvas.getContext('2d');
        if (canvas.width !== Math.round(w * ratio) || canvas.height !== Math.round(h * ratio)) Object.assign(canvas, { width: Math.round(w * ratio), height: Math.round(h * ratio) });
        ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
        ctx.clearRect(0, 0, w, h);
        return { ctx, w, h };
    }
    function disc(ctx, x, y, r, color) { ctx.fillStyle = color; ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI * 2); ctx.fill(); }
    function drawParticles() {
        const { ctx, w, h } = area($('home-particles'));
        for (const p of particles) {
            if (w && h && !still.matches) {
                p.x = (p.x + p.vx / w + 1) % 1;
                p.y = (p.y + p.vy / h + 1) % 1;
            }
            disc(ctx, p.x * w, p.y * h, p.size, `rgba(255, 204, 0, ${p.alpha})`);
        }
    }
    function drawGlobe() {
        const { ctx, w } = area($('home-globe')), c = w / 2, r = w * 0.38, tilt = 0.25;
        if (!w) return;
        const project = p => {
            const x = p.x * Math.cos(turn) + p.z * Math.sin(turn), z = -p.x * Math.sin(turn) + p.z * Math.cos(turn);
            return { x: c + x * r, y: c - (p.y * Math.cos(tilt) - z * Math.sin(tilt)) * r, z: p.y * Math.sin(tilt) + z * Math.cos(tilt) };
        };
        ctx.lineWidth = 1;
        ctx.strokeStyle = 'rgba(255, 204, 0, 0.22)';
        ctx.beginPath(); ctx.arc(c, c, r, 0, Math.PI * 2); ctx.stroke();
        ctx.strokeStyle = 'rgba(255, 255, 255, 0.16)';
        ctx.setLineDash([4, 5]);
        ctx.beginPath(); ctx.ellipse(c, c, r * 1.25, r * 0.42, -0.4, 0, Math.PI * 2); ctx.stroke();
        ctx.setLineDash([]);
        for (const dot of dots) {
            const p = project(dot);
            disc(ctx, p.x, p.y, p.z > 0 ? 1.4 : 0.8, p.z > 0 ? `rgba(255, 204, 0, ${(0.3 + p.z * 0.6).toFixed(2)})` : 'rgba(255, 255, 255, 0.12)');
        }
        for (const node of nodes) {
            const p = project(node), pulse = Math.sin(turn * 9 + node.phase);
            if (p.z <= 0) continue;
            disc(ctx, p.x, p.y, 3, '#ffcc00');
            ctx.strokeStyle = `rgba(255, 204, 0, ${(0.45 - pulse * 0.2).toFixed(2)})`;
            ctx.beginPath(); ctx.arc(p.x, p.y, 8 + pulse * 3, 0, Math.PI * 2); ctx.stroke();
        }
    }
    function animate() {
        cancelAnimationFrame(frame);
        if (!visible()) return; // show() starts it again
        drawParticles();
        drawGlobe();
        if (still.matches) return;
        turn += 0.003;
        frame = requestAnimationFrame(animate);
    }

    $('home-search').addEventListener('submit', event => {
        event.preventDefault();
        const input = $('home-search-input'), value = input.value.trim();
        if (!value) { input.focus(); return; }
        input.value = '';
        window.startIocLookup(value);
    });
    pane.addEventListener('click', event => {
        const shortcut = event.target.closest('[data-home-go]'), row = event.target.closest('[data-recent]');
        if (shortcut) goTo(shortcut.dataset.homeGo);
        else if (row) rows[Number(row.dataset.recent)]?.open();
        else if (event.target.closest('[data-recent-retry]')) loadRecent();
    });
    document.addEventListener('mantis:user-changed', () => { clear(); $('home-search-input').value = ''; });
    document.addEventListener('mantis:user-ready', () => { if (visible()) loadRecent(); });
    window.addEventListener('resize', () => { if (still.matches) animate(); });
    still.addEventListener('change', animate);

    /** app.js calls this whenever it shows Home. */
    window.MantisHome = { show() { animate(); loadRecent(); } };
})();

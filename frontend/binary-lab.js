(function () {

    const state = {

        loaded: false, status: {}, settings: {}, jobs: [], selectedJob: '', view: 'new',

        jobTab: 'queue', // 'queue' | 'analysis' | 'functions' | 'variables' | 'ida-log' | 'reports' | 'events'

        activeSampleIndex: 0, catalogs: {}, idaLogs: {},

        analysisMode: 'html', analysisMarkdownCache: {},

        fnFilter: '', fnScoreFilter: 'all',

        varFilter: '', varKindFilter: 'all',

        idaLogFilter: '', idaAutoScroll: true, idaFilterNoise: true,

        poller: null, showArtifacts: false,

        aiControllers: {}

    };



    async function request(path, options = {}) {

        const response = await fetch(`${API_BASE}${path}`, options);

        const text = await response.text();

        let data = {};

        try { data = text ? JSON.parse(text) : {}; } catch (_) { data = { detail: text }; }

        if (!response.ok) throw new Error(data.detail || `Request failed (${response.status})`);

        return data;

    }



    const esc = (value) => escapeHtml(value == null ? '' : String(value));

    const fmtBytes = (value) => {

        let size = Number(value || 0);

        for (const unit of ['B', 'KB', 'MB', 'GB']) {

            if (size < 1024 || unit === 'GB') return `${size.toFixed(unit === 'B' ? 0 : 1)} ${unit}`;

            size /= 1024;

        }

        return `${size.toFixed(1)} GB`;

    };

    const checked = (value) => value ? 'checked' : '';

    const field = (id, label, value, type = 'text', extra = '') => `

        <label class="bl-field"><span>${esc(label)}</span><input id="${id}" type="${type}" value="${esc(value)}" ${extra}></label>`;

    const toggle = (id, label, value, hint = '', disabled = false) => `

        <label class="bl-toggle${disabled ? ' disabled' : ''}"><input id="${id}" type="checkbox" ${checked(value)} ${disabled ? 'disabled' : ''}><span class="bl-switch" aria-hidden="true"><i></i></span><span class="bl-toggle-copy"><strong>${esc(label)}</strong>${hint ? `<small>${esc(hint)}</small>` : ''}</span></label>`;

    const ACTIVE = ['queued', 'running', 'cancelling'];
    const isActive = job => ACTIVE.includes(job?.status);
    /** The server checks this again. */
    const canDelete = () => { const user = window.MantisAuth?.getUser?.(); return !user || window.MantisAuth.isAdmin(); };
    /** Loaded functions and logs belong to one sample of one job. */
    const slot = (jobId, index = state.activeSampleIndex || 0) => `${jobId}:${index}`;
    const ofSample = (reports, sample, job) => {
        const samples = job.samples || [];
        const index = samples.indexOf(sample);
        return reports.filter(report => report.sample_index === index
            ? report.sample_sha256 === sample.sha256
            : report.sample_index == null && samples.length === 1);
    };
    /** Chooses the sample that a tab shows. */
    const samplePicker = job => (job.samples || []).length < 2 ? '' : `<label class="bl-field bl-sample-picker"><span>Sample</span><select id="bl-sample-picker">${job.samples.map((x, i) => `<option value="${i}" ${i === (state.activeSampleIndex || 0) ? 'selected' : ''}>${esc(x.name)}</option>`).join('')}</select></label>`;

    const sandboxKey = (source) => (localStorage.getItem(`ioc_${source}_key`) || '').trim();



    function shell() {

        const pane = document.getElementById('binary-lab-pane');

        if (!pane) return;

        pane.innerHTML = `

            <div class="bl-shell">

                <header class="page-header">
                    <div class="page-header-main">
                        <div class="page-header-title-row">
                            <span class="material-symbols-outlined page-header-icon" data-nav-icon-tab="binary-lab" aria-hidden="true">memory</span>
                            <h1 class="page-header-title">Malware Analysis</h1>
                        </div>
                        <p class="page-header-description">Analyze a binary and produce an evidence-backed malware analysis report.</p>
                    </div>
                    <div class="page-header-actions"></div>

                    <div class="bl-status" id="bl-engine-status"></div></div>
                </header>

                <nav class="bl-tabs">

                    <button data-bl-view="new"><span class="material-symbols-outlined" aria-hidden="true">add</span> New Analysis</button>

                    <button data-bl-view="jobs"><span class="material-symbols-outlined" aria-hidden="true">checklist</span> Jobs <span id="bl-job-count"></span></button>

                    <button data-bl-view="settings"><span class="material-symbols-outlined" aria-hidden="true">tune</span> Engine Settings</button>

                </nav>

                <main id="bl-content"></main>

            </div>`;

        pane.querySelectorAll('[data-bl-view]').forEach(button => button.addEventListener('click', () => {

            state.view = button.dataset.blView;

            state.showArtifacts = false;

            render();

            if (state.view === 'jobs') {

                refreshJobs();

            }

        }));

    }



    function renderStatus() {

        const target = document.getElementById('bl-engine-status');

        if (!target) return;

        const disasm = (state.settings.disassembler || 'ida').toLowerCase();

        target.innerHTML = `

            <div class="bl-status-strip">

                <span class="bl-diag-badge ${state.status.available ? 'diag-ok' : 'diag-bad'}" title="Binary Analysis Engine status">

                    <span class="bl-live-dot"></span>

                    <span>Engine ${state.status.available ? 'Ready' : 'Offline'}</span>

                </span>

                <button type="button" class="bl-diag-engine ${state.status.ida_available ? 'engine-ready' : 'engine-cfg'}" data-bl-status-settings title="IDA Pro Headless Decompiler">

                    <span class="material-symbols-outlined" aria-hidden="true">deployed_code</span>

                    <span>IDA Pro ${state.status.ida_available ? 'Ready' : 'Configure'}</span>

                </button>

                <button type="button" class="bl-diag-engine ${state.status.ghidra_available ? 'engine-ready' : 'engine-cfg'}" data-bl-status-settings title="Ghidra Headless Decompiler">

                    <span class="material-symbols-outlined" aria-hidden="true">shield</span>

                    <span>Ghidra ${state.status.ghidra_available ? 'Ready' : 'Configure'}</span>

                </button>

                <span class="bl-diag-meta" title="Active Backend">

                    <span class="material-symbols-outlined" aria-hidden="true">bolt</span> Disasm: <strong>${esc(disasm.toUpperCase())}</strong>

                </span>

                <span class="bl-diag-meta" title="Supported Architectures">

                    <span class="material-symbols-outlined" aria-hidden="true">memory</span> Native + .NET

                </span>

            </div>`;

        target.querySelectorAll('[data-bl-status-settings]').forEach(button => button.addEventListener('click', () => {

            state.view = 'settings';

            state.showArtifacts = false;

            render();

        }));

    }



    function optionGrid(prefix = 'bl-run') {

        const s = state.settings;

        return `<div class="bl-option-grid">

            ${toggle(`${prefix}-rename-functions`, 'Rename functions', s.rename_functions, 'LLM-assisted function naming')}

            ${toggle(`${prefix}-rename-address`, 'Include addresses', s.rename_functions_with_address, 'Append original address to names')}

            ${toggle(`${prefix}-rename-variables`, 'Rename variables', s.rename_variables, 'Recover meaningful local names')}

            ${toggle(`${prefix}-workspace`, 'Export AI workspace', s.generate_workspace, 'Code, disassembly, catalogs, AGENTS.md')}

            ${toggle(`${prefix}-analyze`, 'Analyze workspace', s.analyze_workspace, 'Generate autonomous technical report')}

            ${toggle(`${prefix}-autonomous`, 'In-database investigation', s.autonomous_investigation, 'Agent-guided IDA investigation')}

            ${toggle(`${prefix}-attribution`, 'Threat attribution lookup (external OSINT)', s.threat_attribution_lookup, 'Queries local CTI/MISP/YARA plus live external OSINT (ORKL, Abuse.ch, SANS, RIPE). Outbound hashes/IOCs leave this host.')}

            ${toggle(`${prefix}-recursive`, 'Recursive discovery', s.recursive, 'Scan supported files below directories')}

            ${toggle(`${prefix}-cache`, 'Rename cache', s.use_rename_cache, 'Reuse cross-sample naming consensus')}

        </div>
        <div id="${prefix}-api-workspace-warn" class="bl-api-workspace-warning">
            <span class="material-symbols-outlined" aria-hidden="true">warning</span>
            <div>
                <strong>Workspace Analysis with API Provider:</strong> You have selected an API provider. API models analyze aggregated decompilation catalogs and code context up to token limits, but <em>cannot</em> autonomously roam local directories or execute terminal commands like a CLI agent (e.g. Antigravity CLI or Claude Code). For full interactive agentic file inspection, select a CLI provider or run your CLI agent directly inside the generated <code>AI Workspace/</code> directory.
            </div>
        </div>`;

    }



    function runOverrides(prefix = 'bl-run') {

        const triageKey = sandboxKey('triage');
        const vtKey = sandboxKey('vt');
        const triageEnabled = !!triageKey && !!document.getElementById('bl-sandbox-triage')?.checked;
        const vtEnabled = !!vtKey && !!document.getElementById('bl-sandbox-vt')?.checked;
        const tipKey = sandboxKey('tip');
        const tipSandboxEnabled = !!tipKey && !!document.getElementById('bl-sandbox-ktip')?.checked;
        const tipSimilarityEnabled = !!tipKey && !!document.getElementById('bl-similarity-ktip')?.checked;

        return {

            sandbox: {
                triage_enabled: triageEnabled,
                vt_enabled: vtEnabled,
                vt_mode: document.getElementById('bl-sandbox-vt-mode')?.value || 'lookup',
                triage_key: triageEnabled ? triageKey : '',
                vt_key: vtEnabled ? vtKey : '',
                ktip_sandbox_enabled: tipSandboxEnabled,
                ktip_sandbox_key: tipSandboxEnabled ? tipKey : '',
                ktip_similarity_enabled: tipSimilarityEnabled,
                ktip_similarity_key: tipSimilarityEnabled ? tipKey : ''
            },
            disassembler: document.getElementById(`${prefix}-disassembler`)?.value || state.settings.disassembler || 'ida',

            rename_functions: !!document.getElementById(`${prefix}-rename-functions`)?.checked,

            rename_functions_with_address: !!document.getElementById(`${prefix}-rename-address`)?.checked,

            rename_variables: !!document.getElementById(`${prefix}-rename-variables`)?.checked,

            generate_workspace: !!document.getElementById(`${prefix}-workspace`)?.checked,

            analyze_workspace: !!document.getElementById(`${prefix}-analyze`)?.checked,

            autonomous_investigation: !!document.getElementById(`${prefix}-autonomous`)?.checked,

            threat_attribution_lookup: !!document.getElementById(`${prefix}-attribution`)?.checked,

            recursive: !!document.getElementById(`${prefix}-recursive`)?.checked,

            use_rename_cache: !!document.getElementById(`${prefix}-cache`)?.checked,

            dotnet_mode: document.getElementById(`${prefix}-dotnet`)?.value || document.getElementById('bl-run-dotnet')?.value || state.settings.dotnet_mode || 'decompile',

            ...(state.aiControllers[prefix] ? state.aiControllers[prefix].getPayload() : { use_mantis_ai: Boolean(state.settings.use_mantis_ai) }),

        };

    }



    function renderAiProviderSection(prefix, isSettingsView = false) {
        const isRun = (prefix === 'bl-run');
        const cardHead = isRun ? `
            <div class="bl-card-head">
                <div class="bl-card-title">
                    <span class="bl-step">05</span>
                    <div>
                        <h2>AI Provider Override</h2>
                        <p>Uses MANTIS AI Settings by default. Expand only to override for this run.</p>
                    </div>
                </div>
                <span class="material-symbols-outlined" aria-hidden="true">auto_awesome</span>
            </div>
        ` : `
            <div class="bl-card-head">
                <div>
                    <h2>AI Provider &amp; Intelligence</h2>
                    <p>Inherit MANTIS AI settings or manage an independent encrypted Binary Lab provider profile.</p>
                </div>
                <span class="material-symbols-outlined" aria-hidden="true">auto_awesome</span>
            </div>
        `;

        return `
            <section class="bl-card bl-card-wide bl-ai-card">
                ${cardHead}
                <div id="${prefix}-ai-provider-mount"></div>
            </section>
        `;
    }



    function renderNew() {

        const triageAvailable = !!sandboxKey('triage');
        const vtAvailable = !!sandboxKey('vt');
        const tipAvailable = !!sandboxKey('tip');
        const missingKey = source => window.MantisApiKeysUI.keyState(source, { browserOnly: true }).text;
        const idaOk = !!state.status.ida_available;
        const ghidraOk = !!state.status.ghidra_available;
        let activeDisasm = state.settings.disassembler || 'ida';

        if (idaOk && ghidraOk) {
            // Both configured: allow user to choose, default is IDA Pro
            if (activeDisasm !== 'ghidra') activeDisasm = 'ida';
        } else if (idaOk && !ghidraOk) {
            activeDisasm = 'ida';
        } else if (!idaOk && ghidraOk) {
            activeDisasm = 'ghidra';
        } else {
            activeDisasm = '';
        }

        const disasmReady = (idaOk || ghidraOk);
        const idaActive = (activeDisasm === 'ida');
        const ghidraActive = (activeDisasm === 'ghidra');

        const idaCardHtml = `
            <div class="bl-disasm-card ${idaActive ? 'active' : ''} ${idaOk ? '' : 'disabled'}" data-disasm="ida" role="button" tabindex="${idaOk ? '0' : '-1'}" title="${idaOk ? 'Select IDA Pro as disassembler' : 'IDA Pro is not configured in Settings'}">
                <div class="bl-disasm-radio">
                    <span class="material-symbols-outlined" aria-hidden="true">${idaActive ? 'radio_button_checked' : 'fiber_manual_record'}</span>
                </div>
                <div class="bl-disasm-icon bl-disasm-icon-ida">
                    <span class="material-symbols-outlined" aria-hidden="true">deployed_code</span>
                </div>
                <div class="bl-disasm-info">
                    <div class="bl-disasm-title-row">
                        <strong>IDA Pro (Headless)</strong>
                        <span class="bl-status-pill ${idaOk ? 'ready' : 'warn'}">
                            <span class="material-symbols-outlined" aria-hidden="true">${idaOk ? 'check_circle' : 'error'}</span> ${idaOk ? 'Ready' : 'Not configured'}
                        </span>
                    </div>
                    <p class="bl-disasm-desc">Hex-Rays decompilation, in-database LLM function/variable renaming, and interactive multi-turn agent investigation.</p>
                    <div class="bl-disasm-features">
                        <span><span class="material-symbols-outlined" aria-hidden="true">check</span> In-Database Renaming</span>
                        <span><span class="material-symbols-outlined" aria-hidden="true">check</span> Variable Recovery</span>
                        <span><span class="material-symbols-outlined" aria-hidden="true">check</span> Live Agent Turns</span>
                    </div>
                </div>
            </div>
        `;

        const ghidraCardHtml = `
            <div class="bl-disasm-card ${ghidraActive ? 'active' : ''} ${ghidraOk ? '' : 'disabled'}" data-disasm="ghidra" role="button" tabindex="${ghidraOk ? '0' : '-1'}" title="${ghidraOk ? 'Select Ghidra as disassembler' : 'Ghidra is not configured in Settings'}">
                <div class="bl-disasm-radio">
                    <span class="material-symbols-outlined" aria-hidden="true">${ghidraActive ? 'radio_button_checked' : 'fiber_manual_record'}</span>
                </div>
                <div class="bl-disasm-icon bl-disasm-icon-ghidra">
                    <span class="material-symbols-outlined" aria-hidden="true">shield</span>
                </div>
                <div class="bl-disasm-info">
                    <div class="bl-disasm-title-row">
                        <strong>Ghidra (Headless)</strong>
                        <span class="bl-status-pill ${ghidraOk ? 'ready' : 'warn'}">
                            <span class="material-symbols-outlined" aria-hidden="true">${ghidraOk ? 'check_circle' : 'error'}</span> ${ghidraOk ? 'Ready' : 'Not configured'}
                        </span>
                    </div>
                    <p class="bl-disasm-desc">Automated headless analysis, DecompInterface C decompilation, and native Ghidra Project export (.gpr/.rep).</p>
                    <div class="bl-disasm-features">
                        <span><span class="material-symbols-outlined" aria-hidden="true">check</span> Headless Auto-Analysis</span>
                        <span><span class="material-symbols-outlined" aria-hidden="true">check</span> C Source Decompile</span>
                        <span><span class="material-symbols-outlined" aria-hidden="true">check</span> Ghidra Project (.gpr)</span>
                    </div>
                </div>
            </div>
        `;

        return `<div class="bl-grid">

            <section class="bl-card bl-card-wide">

                <div class="bl-card-head"><div class="bl-card-title"><span class="bl-step">01</span><div><h2>Choose input</h2><p>Upload samples or point MANTIS at a host-accessible path.</p></div></div><span class="material-symbols-outlined" aria-hidden="true">verified_user</span></div>

                <div class="bl-source-grid">

                    <label class="bl-drop" id="bl-drop-zone"><input id="bl-files" type="file" multiple><span class="bl-source-icon"><span class="material-symbols-outlined" aria-hidden="true">cloud_upload</span></span><strong>Drop binaries here</strong><span>PE, ELF, Mach-O, IDB/I64, Ghidra GZF/GPR, or managed .NET</span><span class="bl-file-action">Browse files</span><small id="bl-file-summary">No files selected</small></label>

                    <label class="bl-field bl-archive-password"><span>ZIP password (optional)</span><input id="bl-archive-password" type="text" autocomplete="off" spellcheck="false" placeholder="infected and other common passwords are tried"></label>

                    <div class="bl-path">

                        <div class="bl-path-header">

                            <span class="bl-source-icon"><span class="material-symbols-outlined" aria-hidden="true">rule_folder</span></span>

                            <div class="bl-path-copy">

                                <strong>Analyze a local path</strong>

                                <span>File or directory accessible from the MANTIS host</span>

                            </div>

                        </div>

                        <div class="bl-path-field">

                            <span>Host path</span>

                            <div class="bl-input-browse">

                                <input id="bl-path" placeholder="C:\\Samples or /opt/samples">

                                <button type="button" class="btn-secondary bl-browse-btn" id="bl-browse-path" title="Browse for directory"><span class="material-symbols-outlined" aria-hidden="true">folder_open</span> Browse</button>

                            </div>

                        </div>

                    </div>

                </div>

            </section>

            <section class="bl-card bl-card-wide">

                <div class="bl-card-head"><div class="bl-card-title"><span class="bl-step">02</span><div><h2>Disassembler Backend</h2><p>Select the reverse engineering engine to disassemble and decompile native binaries.</p></div></div><span class="material-symbols-outlined" aria-hidden="true">memory</span></div>

                <input type="hidden" id="bl-run-disassembler" value="${activeDisasm}">

                <div class="bl-disasm-grid">
                    ${idaCardHtml}
                    ${ghidraCardHtml}
                </div>

                ${!disasmReady ? '<div class="bl-field-warn-text" style="margin-top: 10px;"><span class="material-symbols-outlined" aria-hidden="true">info</span> Neither IDA Pro nor Ghidra is configured — native PE/ELF/Mach-O disassembly requires configuring an engine in Settings. Managed <strong>.NET assemblies</strong> remain supported via the built-in .NET pipeline.</div>' : ''}

            </section>

            <section class="bl-card bl-card-wide">

                <div class="bl-card-head"><div class="bl-card-title"><span class="bl-step">03</span><div><h2>Analysis Configuration</h2><p>Standardized workflow: disassemble/decompile, export workspace, and generate an evidence-backed malware analysis report.</p></div></div><span class="material-symbols-outlined" aria-hidden="true">schema</span></div>

                <div class="bl-config-summary">
                    <span class="bl-cfg-pill"><span class="material-symbols-outlined" aria-hidden="true">check_circle</span> Local disassembly &amp; workspace</span>
                    <span class="bl-cfg-pill"><span class="material-symbols-outlined" aria-hidden="true">auto_awesome</span> AI: ${state.settings.use_mantis_ai !== false ? 'MANTIS AI Settings' : esc(state.settings.provider || 'Custom')}</span>
                    <span class="bl-cfg-pill"><span class="material-symbols-outlined" aria-hidden="true">lock</span> External sandboxes: Opt-in only</span>
                </div>

                <details class="bl-disclosure">
                    <summary><span class="material-symbols-outlined" aria-hidden="true">tune</span> Advanced Pipeline Options <small>(engine-specific renaming, attribution OSINT, recursive scan)</small></summary>
                    <div class="bl-disclosure-body">${optionGrid()}</div>
                </details>

                <details class="bl-disclosure">
                    <summary><span class="material-symbols-outlined" aria-hidden="true">science</span> External Intelligence &amp; Sandboxes <small>(opt-in · hash lookup or sample upload)</small></summary>
                    <div class="bl-disclosure-body">
                        <div class="bl-form-grid">
                            ${toggle('bl-sandbox-triage', 'Submit to Triage (Sample upload)', false, triageAvailable ? 'Uploads each sample to the Triage public cloud using your configured API key.' : missingKey('triage'), !triageAvailable)}
                            ${toggle('bl-sandbox-vt', 'VirusTotal (Hash lookup or upload)', false, vtAvailable ? 'Default: SHA-256 hash-only lookup. File upload is explicitly opt-in below.' : missingKey('vt'), !vtAvailable)}
                            ${toggle('bl-sandbox-ktip', 'Kaspersky Sandbox (Sample upload · AI-withheld)', false, tipAvailable ? 'Uploads sample to Kaspersky Sandbox. Output is excluded from AI reports.' : missingKey('tip'), !tipAvailable)}
                            ${toggle('bl-similarity-ktip', 'Kaspersky Similarity (Sample upload · AI-withheld)', false, tipAvailable ? 'Uploads sample to Kaspersky Similarity. Output is excluded from AI reports.' : missingKey('tip'), !tipAvailable)}
                        </div>
                        <label class="bl-field" style="margin-top:10px"><span>VirusTotal mode</span><select id="bl-sandbox-vt-mode" disabled><option value="lookup">Hash-only lookup (SHA-256 — sample does not leave host)</option><option value="submit">Upload sample file for analysis (shared with VT community)</option></select></label>
                        <p class="bl-field-warn-text bl-sandbox-notice">Data boundary: local disassembly stays on this host. Enabling Triage, Kaspersky, or VirusTotal Submit uploads the sample file externally. Confirm authorization before enabling.</p>
                    </div>
                </details>

                <details class="bl-disclosure">
                    <summary><span class="material-symbols-outlined" aria-hidden="true">auto_awesome</span> AI Provider Override <small>(default: inherits MANTIS AI Settings)</small></summary>
                    <div class="bl-disclosure-body">${renderAiProviderSection('bl-run')}</div>
                </details>

            </section>

            <section class="bl-card bl-card-wide bl-actions"><div class="bl-ready"><span class="bl-ready-dot"></span><div><strong>${disasmReady ? 'Ready to analyze' : 'Ready for .NET analysis'}</strong><span id="bl-start-note">${disasmReady ? 'Choose a binary upload or local path to start a persistent analysis job.' : 'Managed .NET assemblies can run now. Configure IDA Pro or Ghidra in Settings for native binaries.'}</span></div></div><button id="bl-start" class="btn-primary bl-start"><span class="material-symbols-outlined" aria-hidden="true">play_arrow</span> Start Analysis</button></section>

        </div>`;

    }



    function statusClass(status) {

        return ['complete', 'success'].includes(status) ? 'ok' : status === 'skipped' ? 'warn' : ['failed', 'error'].includes(status) ? 'bad' : ['cancelled', 'cancelling', 'interrupted'].includes(status) ? 'warn' : 'run';

    }





    function normalizeStageId(stage) {

        const s = String(stage || '').toLowerCase().trim();

        if (!s) return '';

        if (s.includes('complete') || s.includes('success')) return 'complete';

        if (s.includes('fail') || s.includes('error')) return 'failed';

        if (s.includes('cancel')) return 'cancelled';

        if (s.includes('interrupt')) return 'interrupted';

        if (s.includes('queue')) return 'queued';

        if (s.includes('disasm') || s.includes('opening in ida') || s.includes('scanning') || s.includes('ghidra') || s.includes('decompil') || s.includes('init')) return 'disasm';

        if (s.includes('exporting') || s.includes('workspace written') || (s.includes('workspace') && !s.includes('analyz'))) return 'workspace';

        if (s.includes('renam') || s.includes('functions') || s.includes('variables')) return 'renaming';

        if (s.includes('investigat') || s.includes('analyz')) return 'investigation';

        if (s.includes('attribut')) return 'attribution';

        if (s.includes('report') || s.includes('deliverable') || s.includes('save') || s.includes('saving')) return 'reports';

        return s;

    }



    function stageMeta(stage) {

        const norm = normalizeStageId(stage);

        const map = {

            init: { label: 'Initializing Engine', icon: 'settings', color: '#60a5fa', desc: 'Preparing runtime environment' },

            disasm: { label: 'Disassembling & Decompiling', icon: 'memory', color: '#38bdf8', desc: 'Running headless IDA Pro / Ghidra analysis' },

            dotnet: { label: 'Decompiling .NET Assemblies', icon: 'deployed_code', color: '#818cf8', desc: 'Running ILSpy export & CIL decompilation' },

            workspace: { label: 'Exporting AI Workspace', icon: 'archive', color: '#fbbf24', desc: 'Building context catalogs, source trees & AGENTS.md' },

            renaming: { label: 'AI Semantic Renaming', icon: 'auto_awesome', color: '#a78bfa', desc: 'LLM recovery of sub_* and local variable names' },

            investigation: { label: 'Autonomous In-Database AI Investigation', icon: 'smart_toy', color: '#f59e0b', desc: 'Multi-turn agent navigating IDA disassembly' },

            attribution: { label: 'Threat Attribution OSINT', icon: 'security', color: '#ec4899', desc: 'Querying threat framework and IOC intelligence' },

            reports: { label: 'Compiling Reports & Deliverables', icon: 'verified_user', color: '#34d399', desc: 'Building publication-grade HTML & PDF reports' },

            complete: { label: 'Analysis Complete', icon: 'check_circle', color: '#4ade80', desc: 'All analysis stages finished successfully' },

            failed: { label: 'Analysis Failed', icon: 'cancel', color: '#f87171', desc: 'Pipeline encountered an error' },

            cancelled: { label: 'Cancelled', icon: 'block', color: '#94a3b8', desc: 'Job execution stopped by user' },

            interrupted: { label: 'Interrupted', icon: 'warning', color: '#fb923c', desc: 'Job was interrupted; resume is available' },

            running: { label: 'Running Pipeline', icon: 'progress_activity', color: '#fbbf24', desc: 'Executing analysis pipeline' },

            queued: { label: 'Queued', icon: 'schedule', color: '#94a3b8', desc: 'Waiting in engine queue' }

        };

        return map[norm] || map[String(stage || '').toLowerCase()] || { label: stage || 'Running', icon: 'play_arrow', color: '#fbbf24', desc: stage || 'Processing' };

    }



    function renderStageStepper(job) {

        const stages = [

            { id: 'disasm', label: 'Disassembly' },

            { id: 'workspace', label: 'AI Workspace' },

            { id: 'renaming', label: 'AI Renaming' },

            { id: 'investigation', label: 'AI Analysis' },

            { id: 'attribution', label: 'Attribution' },

            { id: 'reports', label: 'Deliverables' }

        ];

        const isComplete = ['complete', 'success'].includes(job.status);

        const stageOrder = ['disasm', 'workspace', 'renaming', 'investigation', 'attribution', 'reports', 'complete'];

        const curStageId = normalizeStageId(job.current_stage || job.status);

        const curIdx = isComplete ? 99 : stageOrder.indexOf(curStageId);



        return stages.map((st, i) => {

            const thisIdx = stageOrder.indexOf(st.id);

            const isDone = isComplete || (curIdx > thisIdx);

            const isActive = !isComplete && (curStageId === st.id || (curIdx === -1 && i === 0 && job.status === 'running'));

            const cls = isDone ? 'done' : (isActive ? 'active' : '');

            return `<div class="bl-step-item ${cls}">

                <span class="bl-step-num">${isDone ? '<span class="material-symbols-outlined" aria-hidden="true">check</span>' : (i + 1)}</span>

                <span>${st.label}</span>

                ${i < stages.length - 1 ? '<span class="material-symbols-outlined bl-step-arrow" aria-hidden="true">chevron_right</span>' : ''}

            </div>`;

        }).join('');

    }

    function jobCard(job) {

        const summary = job.summary || {};

        const sm = stageMeta(job.current_stage || job.status);

        const pills = [];

        pills.push(`<span class="bl-stage-pill ${statusClass(job.status)}"><span class="material-symbols-outlined${sm.icon === 'progress_activity' ? ' ms-spin' : ''}" aria-hidden="true">${sm.icon}</span> ${esc(sm.label)}</span>`);

        if (job.has_html_report) {

            pills.push('<span class="bl-pill-report"><span class="material-symbols-outlined" aria-hidden="true">code</span> HTML</span>');

        }

        if (job.has_attribution_report) {

            pills.push('<span class="bl-pill-attr"><span class="material-symbols-outlined" aria-hidden="true">security</span> Attrib</span>');

        }

        return `<article class="bl-job ${state.selectedJob === job.job_id ? 'selected' : ''}" data-job-id="${esc(job.job_id)}">

            <div><span class="bl-state ${statusClass(job.status)}">${esc(job.status)}</span><strong>${esc(job.job_id)}</strong><small>${esc(job.created_at)}</small></div>

            <div class="bl-job-meta">

                <span>${job.samples?.length || 0} sample${job.samples?.length === 1 ? '' : 's'}</span>

                <span>${summary.succeeded || 0} complete</span>

            </div>

            <div class="bl-job-meta" style="margin-top: 5px; flex-wrap: wrap; gap: 4px;">

                ${pills.join(' ')}

            </div>

        </article>`;

    }



    function renderJobs() {

        const selected = state.jobs.find(job => job.job_id === state.selectedJob);

        const emptyListHtml = `
            <div class="bl-jobs-empty-list">
                <div class="bl-empty-list-icon"><span class="material-symbols-outlined" aria-hidden="true">history</span></div>
                <div class="bl-empty-list-title">No Analysis Jobs in Queue</div>
                <div class="bl-empty-list-desc">Run persistent reverse engineering jobs on PE, ELF, DLL, or .NET binaries.</div>
                <button type="button" class="btn-primary bl-empty-start-btn" data-bl-switch="new">
                    <span class="material-symbols-outlined" aria-hidden="true">add</span> Submit First Binary
                </button>
            </div>
        `;

        const zeroStateDetailHtml = `
            <div class="bl-zero-state">
                <div class="bl-zero-header">
                    <div class="bl-zero-icon"><span class="material-symbols-outlined" aria-hidden="true">auto_awesome</span></div>
                    <div class="bl-zero-title-wrap">
                        <h2>AI-Augmented Binary Reverse Engineering</h2>
                        <p>MANTIS integrates headless binary disassemblers with LLM intelligence to de-obfuscate unknown binaries, recover meaningful function symbols, and generate automated CTI investigation briefs.</p>
                    </div>
                </div>

                <div class="bl-zero-pillars">
                    <div class="bl-pillar-card">
                        <div class="bl-pillar-icon"><span class="material-symbols-outlined" aria-hidden="true">code</span></div>
                        <h3>Headless Decompilation</h3>
                        <p>Automated static analysis using <strong>IDA Pro</strong> (Hex-Rays) or <strong>Ghidra</strong> (DecompInterface) to produce high-level C pseudocode.</p>
                        <ul class="bl-pillar-list">
                            <li><span class="material-symbols-outlined" aria-hidden="true">check</span> Hex-Rays / Ghidra C decompilation</li>
                            <li><span class="material-symbols-outlined" aria-hidden="true">check</span> .NET ILSpy C# reconstruction</li>
                            <li><span class="material-symbols-outlined" aria-hidden="true">check</span> Exportable IDB / Ghidra project (.gpr)</li>
                        </ul>
                    </div>

                    <div class="bl-pillar-card">
                        <div class="bl-pillar-icon"><span class="material-symbols-outlined" aria-hidden="true">psychology</span></div>
                        <h3>Semantic De-Obfuscation</h3>
                        <p>Leverages LLMs to infer the semantic role of cryptic subroutines and local stack variables.</p>
                        <ul class="bl-pillar-list">
                            <li><span class="material-symbols-outlined" aria-hidden="true">check</span> In-Database symbol renaming</li>
                            <li><span class="material-symbols-outlined" aria-hidden="true">check</span> Meaningful variable recovery</li>
                            <li><span class="material-symbols-outlined" aria-hidden="true">check</span> Cross-sample naming consensus</li>
                        </ul>
                    </div>

                    <div class="bl-pillar-card">
                        <div class="bl-pillar-icon"><span class="material-symbols-outlined" aria-hidden="true">security</span></div>
                        <h3>Autonomous CTI Briefs</h3>
                        <p>Generates self-contained <code>AI Workspace/</code> folders with structured catalogs and full attribution intelligence.</p>
                        <ul class="bl-pillar-list">
                            <li><span class="material-symbols-outlined" aria-hidden="true">check</span> Malware family &amp; actor attribution</li>
                            <li><span class="material-symbols-outlined" aria-hidden="true">check</span> Interactive HTML &amp; Markdown reports</li>
                            <li><span class="material-symbols-outlined" aria-hidden="true">check</span> AGENTS.md for autonomous agents</li>
                        </ul>
                    </div>
                </div>

                <div class="bl-zero-actions">
                    <button type="button" class="btn-primary bl-cta-btn" data-bl-switch="new">
                        <span class="material-symbols-outlined" aria-hidden="true">add</span> Submit Binary for Analysis
                    </button>
                    <button type="button" class="btn-secondary bl-settings-btn" data-bl-switch="settings">
                        <span class="material-symbols-outlined" aria-hidden="true">tune</span> Engine &amp; Disassembler Settings
                    </button>
                </div>
            </div>
        `;

        const jobCardsHtml = state.jobs.length > 0
            ? state.jobs.map(jobCard).join('')
            : emptyListHtml;

        const detailHtml = selected
            ? renderJobDetail(selected)
            : zeroStateDetailHtml;

        return `
            <div class="bl-jobs-layout">
                <section class="bl-card bl-job-list">
                    <div class="bl-card-head">
                        <div>
                            <h2>Analysis Jobs</h2>
                            <p>Persistent queue &amp; run history (${state.jobs.length})</p>
                        </div>
                        <button id="bl-refresh" class="btn-secondary" title="Refresh jobs">
                            <span class="material-symbols-outlined" aria-hidden="true">refresh</span>
                        </button>
                    </div>
                    <div class="bl-job-cards-container">${jobCardsHtml}</div>
                </section>
                <section class="bl-card bl-job-detail">${detailHtml}</section>
            </div>
        `;

    }



    function renderJobDetail(job) {

        const events = (job.events || []).slice(-100).reverse();

        const reports = job.reports || [];

        const sm = stageMeta(job.current_stage || job.status);

        const progress = job.progress || null;

        const selectedSample = (job.samples || [])[state.activeSampleIndex || 0];
        const catalog = state.catalogs[slot(job.job_id)];
        const counts = {
            ...selectedSample?.counts,
            ...(catalog && { functions: catalog.functions?.length, function_variables: catalog.variables?.length }),
        };



        // Progress bar HTML

        let progressHtml = '';

        if (progress && progress.total) {

            progressHtml = `<div class="bl-progress-wrap">${MantisUtils.progressHtml({
                percent: Number(progress.percent) || 100 * (progress.current || 0) / progress.total,
                state: ({ complete: 'completed', completed: 'completed', failed: 'failed', cancelled: 'cancelled' })[job.status],
                label: progress.message || job.stage_message || sm.desc, detail: `${progress.current || 0} of ${progress.total}`,
            })}</div>`;
        } else if (['running', 'queued'].includes(job.status)) {
            progressHtml = `<div class="bl-progress-wrap">${MantisUtils.progressHtml({ label: job.stage_message || sm.desc })}</div>`;

        }



        // Active tab content

        let tabContent = '';

        if (state.jobTab === 'queue') {

            tabContent = renderTabQueue(job, reports);

        } else if (state.jobTab === 'sandbox') {
            tabContent = renderSandbox(job);
        } else if (state.jobTab === 'analysis') {

            tabContent = renderTabAnalysis(job, reports);

        } else if (state.jobTab === 'functions') {

            tabContent = renderTabFunctions(job);

        } else if (state.jobTab === 'variables') {

            tabContent = renderTabVariables(job);

        } else if (state.jobTab === 'ida-log') {

            tabContent = renderTabIdaLog(job);

        } else if (state.jobTab === 'reports') {

            tabContent = renderTabReports(job, reports);

        } else {

            tabContent = renderTabEvents(events);

        }



        const primarySample = (job.samples || [])[0] || {};

        const primarySampleName = primarySample.name || job.job_id;

        const createdDate = job.created_at ? new Date(job.created_at).toLocaleString() : '';



        return `<div class="bl-job-header-card">

                <div class="bl-job-header-main">

                    <div class="bl-job-title-stack">

                        <div class="bl-job-eyebrow">

                            <span class="bl-job-badge-tag"><span class="material-symbols-outlined" aria-hidden="true">science</span> ANALYSIS JOB</span>

                            <span class="bl-job-id-mono">${esc(job.job_id)}</span>

                            <button type="button" class="bl-btn-icon-copy" title="Copy Job ID" onclick="navigator.clipboard.writeText('${esc(job.job_id)}'); showNotification('Copied Job ID');">

                                <span class="material-symbols-outlined" aria-hidden="true">content_copy</span>

                            </button>

                        </div>

                        <h2 class="bl-job-headline">${esc(primarySampleName)}</h2>

                        <div class="bl-job-meta-row">

                            ${createdDate ? `<span><span class="material-symbols-outlined" aria-hidden="true">schedule</span> ${esc(createdDate)}</span><span class="bl-dot-sep">·</span>` : ''}

                            <span><span class="material-symbols-outlined" aria-hidden="true">memory</span> ${esc((job.settings?.disassembler || 'IDA').toUpperCase())} Decompiler</span>

                            <span class="bl-dot-sep">·</span>

                            <span><span class="material-symbols-outlined" aria-hidden="true">layers</span> ${job.samples?.length || 1} Target Sample${(job.samples?.length || 1) > 1 ? 's' : ''}</span>

                            <span class="bl-dot-sep">·</span>

                            <span title="${esc(job.output_root)}"><span class="material-symbols-outlined" aria-hidden="true">folder</span> <code>output/${esc(job.job_id)}</code></span>

                        </div>

                    </div>

                    <div class="bl-job-status-group">

                        <span class="bl-state ${statusClass(job.status)}">${esc(job.status.toUpperCase())}</span>

                    </div>

                </div>

            </div>



            <!-- Stage Card & Stepper Banner -->

            <section class="bl-stage-card">

                <div class="bl-stage-main">

                    <div class="bl-stage-indicator">

                        <span class="bl-stage-icon" style="background: ${sm.color}22; color: ${sm.color}; border: 1px solid ${sm.color}55;">

                            <span class="material-symbols-outlined${sm.icon === 'progress_activity' ? ' ms-spin' : ''}" aria-hidden="true">${sm.icon}</span>

                        </span>

                        <div class="bl-stage-copy">

                            <div class="bl-stage-title-row">

                                <span class="bl-stage-kicker">CURRENT STAGE</span>

                                <span class="bl-stage-badge" style="background: ${sm.color}22; color: ${sm.color}; border: 1px solid ${sm.color}44;">${esc(sm.label)}</span>

                            </div>

                            <strong class="bl-stage-text">${esc(job.stage_message || sm.desc)}</strong>

                        </div>

                    </div>

                    ${progressHtml}

                </div>

                <div class="bl-stepper">

                    ${renderStageStepper(job)}

                </div>

            </section>



            <div class="bl-toolbar">

                ${isActive(job) ? `<button id="bl-cancel" class="btn-secondary" ${job.status === 'cancelling' ? 'disabled' : ''}><span class="material-symbols-outlined" aria-hidden="true">stop</span> ${job.status === 'cancelling' ? 'Stopping' : 'Stop'}</button>` : ''}

                ${['failed', 'cancelled', 'interrupted'].includes(job.status) ? '<button id="bl-resume" class="btn-secondary"><span class="material-symbols-outlined" aria-hidden="true">fast_forward</span> Resume</button>' : ''}

                <button id="bl-artifacts" class="btn-secondary ${state.showArtifacts ? 'active' : ''}"><span class="material-symbols-outlined" aria-hidden="true">${state.showArtifacts ? 'folder_off' : 'folder_open'}</span> ${state.showArtifacts ? 'Hide Files' : 'All Files'}</button>

                ${!['queued', 'running', 'cancelling'].includes(job.status) ? `<a class="btn-secondary" href="${API_BASE}/api/binary-lab/jobs/${encodeURIComponent(job.job_id)}/download" target="_blank" rel="noopener"><span class="material-symbols-outlined" aria-hidden="true">folder_zip</span> Download ZIP</a>` : ''}

                ${!isActive(job) && canDelete() ? '<button id="bl-delete" class="btn-secondary"><span class="material-symbols-outlined" aria-hidden="true">delete</span> Delete</button>' : ''}

            </div>



            <!-- Navigation Tabs -->

            <nav class="bl-detail-tabs">

                <button type="button" class="bl-job-tab-btn ${state.jobTab === 'queue' ? 'active' : ''}" data-bl-job-tab="queue">

                    <span class="material-symbols-outlined" aria-hidden="true">layers</span> Overview <span class="bl-tab-pill">${job.samples?.length || 0}</span>

                </button>

                <button type="button" class="bl-job-tab-btn ${state.jobTab === 'analysis' ? 'active' : ''}" data-bl-job-tab="analysis">

                    <span class="material-symbols-outlined" aria-hidden="true">psychology</span> Analysis Report ${reports.some(r => r.is_html) ? '<span class="bl-tab-pill bl-tab-pill-ok">Ready</span>' : (['running', 'queued'].includes(job.status) && ['investigation', 'workspace'].includes(normalizeStageId(job.current_stage)) ? '<span class="bl-tab-pill bl-tab-pill-run"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Active</span>' : '')}

                </button>

                <button type="button" class="bl-job-tab-btn ${state.jobTab === 'functions' ? 'active' : ''}" data-bl-job-tab="functions">

                    <span class="material-symbols-outlined" aria-hidden="true">code</span> Technical Details <span class="bl-tab-pill" id="bl-tab-fn-pill">${counts.functions || ''}</span>

                </button>

                ${counts.function_variables ? `<button type="button" class="bl-job-tab-btn ${state.jobTab === 'variables' ? 'active' : ''}" data-bl-job-tab="variables">

                    <span class="material-symbols-outlined" aria-hidden="true">deployed_code</span> Variables <span class="bl-tab-pill" id="bl-tab-var-pill">${counts.function_variables}</span>

                </button>` : ''}

                <button type="button" class="bl-job-tab-btn ${state.jobTab === 'sandbox' ? 'active' : ''}" data-bl-job-tab="sandbox"><span class="material-symbols-outlined" aria-hidden="true">science</span> External Intel</button>

                <button type="button" class="bl-job-tab-btn ${state.jobTab === 'reports' ? 'active' : ''}" data-bl-job-tab="reports">

                    <span class="material-symbols-outlined" aria-hidden="true">verified_user</span> Deliverables <span class="bl-tab-pill">${reports.length}</span>

                </button>

                <button type="button" class="bl-job-tab-btn ${['ida-log', 'events'].includes(state.jobTab) ? 'active' : ''}" data-bl-job-tab="ida-log">

                    <span class="material-symbols-outlined" aria-hidden="true">terminal</span> Execution Logs <span class="bl-tab-pill">${events.length}</span>

                </button>

            </nav>



            ${renderRejected(job)}

            <div class="bl-tab-content">

                ${['analysis', 'functions', 'variables', 'ida-log'].includes(state.jobTab) ? samplePicker(job) : ''}

                ${tabContent}

            </div>



            <div id="bl-artifact-list"></div>`;

    }



    /** Files of the upload that are not part of the analysis, with the reason. */
    function renderRejected(job) {
        const rows = job.rejected || [];
        if (!rows.length) return '';
        const nameOf = path => String(path || '').split(/[\\/]/).pop();
        return `<details class="bl-rejected"><summary>${rows.length} ${rows.length === 1 ? 'file was' : 'files were'} not analyzed</summary><ul>${rows.slice(0, 100).map(row => `<li><strong>${esc(nameOf(row.path))}</strong> ${esc(row.reason)}</li>`).join('')}</ul>${rows.length > 100 ? `<p>The first 100 are listed.</p>` : ''}</details>`;
    }

    function renderSandbox(job) {
        const rows = (job.samples || []).map(sample => {
            const sources = sample.sandbox || {};
            const items = ['triage', 'vt', 'ktip_sandbox', 'ktip_similarity', 'combined'].filter(name => sources[name]).map(name => {
                const item = sources[name];
                const title = {triage: 'Triage', vt: 'VirusTotal', ktip_sandbox: 'Kaspersky Sandbox',
                    ktip_similarity: 'Kaspersky Similarity', combined: 'AI Combined Report'}[name];
                const link = item.report_path ? `<a class="btn-secondary bl-sm-btn" target="_blank" rel="noopener" href="${API_BASE}/api/binary-lab/jobs/${encodeURIComponent(job.job_id)}/artifacts/${item.report_path.split('/').map(encodeURIComponent).join('/')}">Open ${name === 'combined' ? 'report' : 'raw JSON'}</a>` : '';
                const related = (item.related_hashes || []).map(hash =>
                    `<div><a href="?type=hash&amp;lookup=${encodeURIComponent(hash)}" target="_blank" rel="noopener">${esc(hash)}</a></div>`
                ).join('');
                const archiveForm = name === 'ktip_sandbox' && item.status === 'complete' && item.task_id && sandboxKey('tip') ? `
                    <form data-bl-ktip-archive="${esc(item.task_id)}" class="bl-form-grid" style="margin-top:12px">
                        <label class="bl-field"><span>Sample type</span><select name="kind"><option value="drop_file">Dropped file</option><option value="transferred_file">Transferred file</option></select></label>
                        <label class="bl-field"><span>Sample MD5 from report</span><input name="md5" required pattern="[A-Fa-f0-9]{32}" maxlength="32"></label>
                        <button class="btn-secondary" type="submit">Download password-protected ZIP</button>
                    </form>` : '';
                return `<div class="bl-card"${name.startsWith('ktip_') ? ' data-ai-withheld' : ''} style="margin:10px 0"><strong>${title}</strong> <span class="bl-status-pill ${statusClass(item.status)}">${esc(item.status)}</span><p>${esc(item.message || '')}</p>${link}${related}${archiveForm}</div>`;
            }).join('');
            return `<section class="bl-card" style="margin-bottom:12px"><h3>${esc(sample.name)}</h3><small>${esc(sample.sha256)}</small>${items || '<p>No external sandbox selected for this job.</p>'}</section>`;
        }).join('');
        return rows || '<p>No samples available.</p>';
    }

    function renderTabAnalysis(job, reports) {

        const sampleIdx = state.activeSampleIndex || 0;

        const sample = (job.samples || [])[sampleIdx] || (job.samples || [])[0] || {};

        const sampleName = sample.name || '';

        const sampleHash = (sample.sha256 || '').substring(0, 12);



        // Find primary report for active sample (or first HTML report in job)

        const own = ofSample(reports, sample, job);
        let sRep = own.find(r => r.is_html);

        if (!sRep) sRep = own[0];



        const isRunning = ['running', 'queued'].includes(job.status);

        const curStageId = normalizeStageId(job.current_stage);

        const isAnalyzing = isRunning && (curStageId === 'investigation' || curStageId === 'renaming' || curStageId === 'workspace');



        if (!sRep && isAnalyzing) {

            return `<div class="bl-analysis-wrap">

                <div class="bl-analysis-running">

                    <div class="bl-analysis-spinner"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">smart_toy</span></div>

                    <div class="bl-analysis-running-copy">

                        <h3>Autonomous In-Database AI Investigation In Progress</h3>

                        <p>${esc(job.stage_message || 'The AI agent is actively reverse engineering functions, inspecting decompiled control flow, and discovering capabilities in IDA Pro...')}</p>

                        <div class="bl-analysis-steps">

                            <div class="bl-step-point active"><span class="material-symbols-outlined" aria-hidden="true">check</span> Binary Disassembly & Context Catalogs Extracted</div>

                            <div class="bl-step-point active"><span class="material-symbols-outlined" aria-hidden="true">check</span> Semantic Function & Variable Recovery Completed</div>

                            <div class="bl-step-point active"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Autonomous In-Database Deep Reverse Engineering & Threat Attribution</div>

                            <div class="bl-step-point"><span class="material-symbols-outlined" aria-hidden="true">fiber_manual_record</span> Compiling Publication-Grade Technical Research Report</div>

                        </div>

                    </div>

                </div>

            </div>`;

        }



        if (!sRep) {

            return `<div class="bl-empty" style="padding: 40px 20px;">

                <span class="material-symbols-outlined" style="font-size: 2.5rem; margin-bottom: 12px; color: var(--accent); opacity: 0.8;" aria-hidden="true">psychology</span>

                <h3>No AI Analysis Report Available Yet</h3>

                <p>${esc(sample.result?.workspace_analysis?.message || 'Generate a report from the existing workspace using the configured AI provider.')}</p>
                ${!isRunning && sample.result?.workspace_path ? '<button type="button" class="btn-primary" id="bl-retry-report">Generate report from workspace</button>' : ''}

            </div>`;

        }



        const htmlUrl = `${API_BASE}/api/binary-lab/jobs/${encodeURIComponent(job.job_id)}/artifacts/${sRep.path.split('/').map(encodeURIComponent).join('/')}`;

        const pdfUrl = sRep.pdf_path ? `${API_BASE}/api/binary-lab/jobs/${encodeURIComponent(job.job_id)}/artifacts/${sRep.pdf_path.split('/').map(encodeURIComponent).join('/')}` : null;

        const mdPath = sRep.md_path || (sRep.path.replace(/\.html?$/i, '.md'));

        const mode = state.analysisMode || 'html';



        return `<div class="bl-analysis-wrap">

            <div class="bl-analysis-toolbar">

                <div class="bl-analysis-header-info">

                    <h3><span class="material-symbols-outlined" style="color: var(--accent);" aria-hidden="true">psychology</span> AI Malware Analysis & Technical Report</h3>

                    <div class="bl-analysis-pills">

                        <span>Sample: <strong>${esc(sample.name || sRep.title || 'Analyzed Binary')}</strong></span>

                        ${sample.file_type ? `<span>${esc(sample.file_type)}</span>` : ''}

                        ${sRep.has_attribution && sRep.attribution_hypothesis ? `<span class="bl-badge bl-badge-attr" title="Structured Threat Attribution Verified"><span class="material-symbols-outlined" aria-hidden="true">security</span> Threat Attribution: <strong>${esc(sRep.attribution_hypothesis)}</strong> (${esc(sRep.attribution_confidence || 'Moderate')})</span>` : ''}

                    </div>

                </div>

                <div class="bl-analysis-actions">

                    <div class="bl-view-switch">

                        <button type="button" class="bl-switch-btn ${mode === 'html' ? 'active' : ''}" id="bl-switch-html" title="View formatted interactive HTML report"><span class="material-symbols-outlined" aria-hidden="true">language</span> Interactive Report</button>

                        <button type="button" class="bl-switch-btn ${mode === 'md' ? 'active' : ''}" id="bl-switch-md" title="View Markdown technical text"><span class="material-symbols-outlined" aria-hidden="true">article</span> Technical Notes (MD)</button>

                    </div>

                    <a class="btn-primary bl-sm-btn" href="${htmlUrl}" target="_blank" title="Open report directly in a new browser tab without downloading"><span class="material-symbols-outlined" aria-hidden="true">open_in_new</span> View in Tab</a>

                    <a class="btn-secondary bl-sm-btn" href="${htmlUrl}?download=1" download title="Download HTML report file"><span class="material-symbols-outlined" aria-hidden="true">download</span> Download HTML</a>

                    ${pdfUrl ? `<a class="btn-secondary bl-sm-btn" href="${pdfUrl}" target="_blank" title="View PDF directly in browser"><span class="material-symbols-outlined" aria-hidden="true">picture_as_pdf</span> View PDF</a>` : ''}

                    ${pdfUrl ? `<a class="btn-secondary bl-sm-btn" href="${pdfUrl}?download=1" download title="Download PDF file"><span class="material-symbols-outlined" aria-hidden="true">download</span> Download PDF</a>` : ''}

                </div>

            </div>



            ${mode === 'html' ? `

            <div class="bl-analysis-iframe-container">

                <iframe class="bl-analysis-iframe" src="${htmlUrl}" title="AI Analysis Report" sandbox></iframe>

            </div>` : `

            <div class="bl-analysis-md-container" id="bl-analysis-md-view">

                <div class="bl-empty"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Loading technical markdown...</div>

            </div>`}

        </div>`;

    }



    function renderTabQueue(job, reports) {

        if (!job.samples?.length) {

            return '<div class="bl-empty"><span class="material-symbols-outlined" aria-hidden="true">layers</span> No samples in this job queue.</div>';

        }



        return `<div class="bl-queue-container">${job.samples.map((sample, index) => {

            const sampleName = sample.name || '';

            const sampleHash = (sample.sha256 || '').substring(0, 12);

            const isSingleSample = (job.samples || []).length === 1;

            const own = ofSample(reports, sample, job);
            const sHtmlRep = own.find(r => r.is_html);

            const sAttrRep = own.find(r => r.attribution_report_path);

            const sampleStage = (sample.status === 'running' && job.current_stage) ? job.current_stage : (sample.stage || sample.status);

            const sampleSm = stageMeta(sampleStage);

            const cnt = sample.counts || (isSingleSample ? job.counts : null) || {};

            const hasTriageFlags = (cnt.triage_flagged || 0) > 0 || Boolean(sample.suspicious);



            const attrHyp = sample.attribution_hypothesis || own.find(r => r.attribution_hypothesis)?.attribution_hypothesis;

            const attrConf = sample.attribution_confidence || own.find(r => r.attribution_confidence)?.attribution_confidence || 'Not stated';



            return `

            <div class="bl-queue-card">

                <!-- Top Row: File Identity & Badges -->

                <div class="bl-qc-top">

                    <div class="bl-qc-identity">

                        <div class="bl-qc-icon-wrap ${hasTriageFlags ? 'bl-qc-icon-mal' : ''}">

                            <span class="material-symbols-outlined" aria-hidden="true">${hasTriageFlags ? 'warning' : 'description'}</span>

                        </div>

                        <div class="bl-qc-title-box">

                            <div class="bl-qc-name-row">

                                <h3 class="bl-qc-name">${esc(sample.name)}</h3>

                                <span class="bl-qc-tag">${esc(sample.file_type || sample.kind || 'PE Executable')}</span>

                                <span class="bl-qc-size">${fmtBytes(sample.size)}</span>

                            </div>

                            <div class="bl-qc-hashes">

                                ${sample.sha256 ? `

                                <span class="bl-qc-hash-pill" title="Click to copy full SHA-256" onclick="navigator.clipboard.writeText('${esc(sample.sha256)}'); showNotification('Copied SHA-256');">

                                    <span class="bl-hash-label">SHA-256</span>

                                    <code>${esc(sample.sha256.substring(0, 20))}...${esc(sample.sha256.substring(sample.sha256.length - 8))}</code>

                                    <span class="material-symbols-outlined" aria-hidden="true">content_copy</span>

                                </span>` : ''}

                                ${sample.md5 ? `

                                <span class="bl-qc-hash-pill" title="Click to copy full MD5" onclick="navigator.clipboard.writeText('${esc(sample.md5)}'); showNotification('Copied MD5');">

                                    <span class="bl-hash-label">MD5</span>

                                    <code>${esc(sample.md5)}</code>

                                    <span class="material-symbols-outlined" aria-hidden="true">content_copy</span>

                                </span>` : ''}

                            </div>

                        </div>

                    </div>



                    <div class="bl-qc-status-badges">

                        <span class="bl-state ${statusClass(sample.status)}">${esc(sample.status.toUpperCase())}</span>

                        <span class="bl-stage-pill ${statusClass(sample.status)}">

                            <span class="material-symbols-outlined" aria-hidden="true">${sampleSm.icon}</span> ${esc(sampleSm.label)}

                        </span>

                    </div>

                </div>



                <!-- 5 Metrics Tiles Grid -->

                <div class="bl-qc-metrics-grid">

                    <div class="bl-qc-metric-tile bl-qc-quick-tab" data-tab="functions" data-sample-idx="${index}" role="button" tabindex="0" style="cursor: pointer;" title="Click to inspect functions catalog">

                        <div class="bl-qc-metric-icon"><span class="material-symbols-outlined" aria-hidden="true">code</span></div>

                        <div class="bl-qc-metric-data">

                            <span class="bl-qc-metric-val">${cnt.functions || 0}</span>

                            <span class="bl-qc-metric-lbl">Functions</span>

                        </div>

                    </div>

                    <div class="bl-qc-metric-tile bl-qc-quick-tab" data-tab="variables" data-sample-idx="${index}" role="button" tabindex="0" style="cursor: pointer;" title="Click to inspect variables catalog">

                        <div class="bl-qc-metric-icon"><span class="material-symbols-outlined" aria-hidden="true">deployed_code</span></div>

                        <div class="bl-qc-metric-data">

                            <span class="bl-qc-metric-val">${cnt.function_variables || 0}</span>

                            <span class="bl-qc-metric-lbl">Variables</span>

                        </div>

                    </div>

                    <div class="bl-qc-metric-tile">

                        <div class="bl-qc-metric-icon"><span class="material-symbols-outlined" aria-hidden="true">format_quote</span></div>

                        <div class="bl-qc-metric-data">

                            <span class="bl-qc-metric-val">${cnt.strings || 0}</span>

                            <span class="bl-qc-metric-lbl">Strings</span>

                        </div>

                    </div>

                    <div class="bl-qc-metric-tile">

                        <div class="bl-qc-metric-icon"><span class="material-symbols-outlined" aria-hidden="true">login</span></div>

                        <div class="bl-qc-metric-data">

                            <span class="bl-qc-metric-val">${cnt.imports || 0}</span>

                            <span class="bl-qc-metric-lbl">Imports</span>

                        </div>

                    </div>

                    <div class="bl-qc-metric-tile ${(cnt.triage_flagged || 0) > 0 ? 'bl-qc-metric-alert' : ''}">

                        <div class="bl-qc-metric-icon"><span class="material-symbols-outlined" aria-hidden="true">warning</span></div>

                        <div class="bl-qc-metric-data">

                            <span class="bl-qc-metric-val">${cnt.triage_flagged || 0}</span>

                            <span class="bl-qc-metric-lbl">Suspicious</span>

                        </div>

                    </div>

                </div>



                <!-- Threat Attribution Callout (if available) -->

                ${(sAttrRep || attrHyp) ? `

                <div class="bl-qc-attrib-callout">

                    <div class="bl-qc-attrib-badge">

                        <span class="material-symbols-outlined" aria-hidden="true">security</span> Threat Attribution Assessment

                    </div>

                    <div class="bl-qc-attrib-body">

                        <div>

                            <span class="bl-qc-attrib-label">Attributed Actor / Malware Cluster</span>

                            <strong class="bl-qc-attrib-hyp">${esc(attrHyp || 'No hypothesis stated')}</strong>

                        </div>

                        <div>

                            <span class="bl-qc-attrib-label">Confidence</span>

                            <span class="bl-conf-pill ${esc(attrConf.toLowerCase())}">${esc(attrConf)}</span>

                        </div>

                    </div>

                </div>` : ''}



                <!-- Bottom Actions Bar -->

                <div class="bl-qc-actions">

                    <div class="bl-qc-actions-left">

                        <button type="button" class="btn-secondary bl-sm-btn" data-triage-index="${index}" title="Sections, imports, addresses and other facts. Needs no disassembler and no AI.">
                            <span class="material-symbols-outlined" aria-hidden="true">troubleshoot</span> Static Triage
                        </button>

                        <button type="button" class="btn-secondary bl-sm-btn bl-qc-quick-tab" data-tab="functions" data-sample-idx="${index}">

                            <span class="material-symbols-outlined" aria-hidden="true">code</span> Inspect Functions (${cnt.functions || 0})

                        </button>

                        <button type="button" class="btn-secondary bl-sm-btn bl-qc-quick-tab" data-tab="variables" data-sample-idx="${index}">

                            <span class="material-symbols-outlined" aria-hidden="true">deployed_code</span> Variables (${cnt.function_variables || 0})

                        </button>

                    </div>

                    <div class="bl-qc-actions-right">

                        ${sHtmlRep ? `

                        <button type="button" class="btn-primary bl-sm-btn bl-view-analysis-btn" data-sample-idx="${index}">

                            <span class="material-symbols-outlined" aria-hidden="true">psychology</span> AI Analysis

                        </button>

                        <a class="btn-secondary bl-sm-btn" href="${API_BASE}/api/binary-lab/jobs/${encodeURIComponent(job.job_id)}/artifacts/${sHtmlRep.path.split('/').map(encodeURIComponent).join('/')}" target="_blank">

                            <span class="material-symbols-outlined" aria-hidden="true">code</span> HTML Report

                        </a>` : ''}

                        ${sAttrRep ? `

                        <a class="btn-secondary bl-sm-btn bl-btn-attr" href="${API_BASE}/api/binary-lab/jobs/${encodeURIComponent(job.job_id)}/artifacts/${sAttrRep.attribution_report_path.split('/').map(encodeURIComponent).join('/')}" target="_blank">

                            <span class="material-symbols-outlined" aria-hidden="true">security</span> Attribution

                        </a>` : ''}

                        ${sample.status === 'complete' ? `
                        <button type="button" class="btn-secondary bl-sm-btn" data-case-index="${index}" title="Select and promote sample evidence to Case Manager.">
                            <span class="material-symbols-outlined" aria-hidden="true">add_circle</span> Promote Evidence
                        </button>
                        <button type="button" class="btn-secondary bl-sm-btn" data-investigation-index="${index}" title="Link this analysis to a case in Case Manager">
                            <span class="material-symbols-outlined" aria-hidden="true">add</span> Add to Case
                        </button>` : ''}

                    </div>

                </div>

            </div>`;

        }).join('')}</div>`;

    }



        function renderTabFunctions(job) {

        const cat = state.catalogs[slot(job.job_id)];

        if (!cat) {

            loadCatalogs(job.job_id);

            return '<div class="bl-empty"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Loading function catalog...</div>';

        }

        let funcs = cat.functions || [];

        if (!funcs.length) return '<div class="bl-empty">No analyzed functions available for this job yet.</div>';



        const filterText = (state.fnFilter || '').toLowerCase().trim();

        const scoreFilter = state.fnScoreFilter || 'all';



        const filtered = funcs.filter(f => {

            if (scoreFilter === 'suspicious' && !(f.triage_score > 0)) return false;

            if (scoreFilter === 'renamed' && !f.original_name) return false;

            if (filterText) {

                const combined = `${f.address} ${f.name} ${f.original_name || ''} ${(f.capabilities || []).join(' ')} ${(f.imports_called || []).join(' ')}`.toLowerCase();

                return combined.includes(filterText);

            }

            return true;

        });



        return `<div>

            <div class="bl-tab-search-bar">

                <div class="bl-search-input-wrap">

                    <span class="material-symbols-outlined" aria-hidden="true">search</span>

                    <input type="text" id="bl-fn-search" value="${esc(state.fnFilter)}" placeholder="Filter functions by name, address, capability, or imports...">

                </div>

                <select id="bl-fn-score-filter" class="bl-filter-select">

                    <option value="all" ${scoreFilter === 'all' ? 'selected' : ''}>All Functions (${funcs.length})</option>

                    <option value="suspicious" ${scoreFilter === 'suspicious' ? 'selected' : ''}>Suspicious Only (Score > 0)</option>

                    <option value="renamed" ${scoreFilter === 'renamed' ? 'selected' : ''}>AI Renamed Only</option>

                </select>

                <small style="color: var(--text-muted); font-size: .72rem;">Showing ${filtered.length} of ${funcs.length}</small>

            </div>

            <div class="bl-table-wrap">

                <table class="bl-data-table">

                    <thead>

                        <tr>

                            <th>Address</th>

                            <th>Function Name</th>

                            <th>Original Name</th>

                            <th>Size</th>

                            <th>Triage Score</th>

                            <th>Capabilities</th>

                            <th>Imports Called</th>

                            <th>Callers / Callees</th>

                        </tr>

                    </thead>

                    <tbody>

                        ${filtered.slice(0, 300).map(f => {

                            const scoreClass = f.triage_score >= 10 ? 'bl-score-high' : (f.triage_score > 0 ? 'bl-score-med' : 'bl-score-low');

                            return `<tr>

                                <td class="bl-mono bl-nowrap">${esc(f.address)}</td>

                                <td>

                                    <strong>${esc(f.name)}</strong>

                                    ${f.original_name ? '<span class="bl-renamed-tag"><span class="material-symbols-outlined" aria-hidden="true">auto_awesome</span> Renamed</span>' : ''}

                                </td>

                                <td class="bl-nowrap"><span class="bl-mono" style="color: var(--text-muted);">${f.original_name ? esc(f.original_name) : '—'}</span></td>

                                <td class="bl-nowrap">${f.size} B</td>

                                <td class="bl-nowrap"><span class="bl-score-pill ${scoreClass}">${f.triage_score || 0}</span></td>

                                <td>${(f.capabilities || []).map(c => `<span class="bl-cap-tag">${esc(c)}</span>`).join('') || '—'}</td>

                                <td style="max-width: 360px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${esc((f.imports_called || []).join(', '))}">

                                    ${esc((f.imports_called || []).join(', ')) || '—'}

                                </td>

                                <td class="bl-mono bl-nowrap">${(f.callers || []).length} / ${(f.callees || []).length}</td>

                            </tr>`;

                        }).join('')}

                    </tbody>

                </table>

            </div>

        </div>`;

    }



    function renderTabVariables(job) {

        const cat = state.catalogs[slot(job.job_id)];

        if (!cat) {

            loadCatalogs(job.job_id);

            return '<div class="bl-empty"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Loading variables catalog...</div>';

        }

        let vars = cat.variables || [];

        if (!vars.length) return '<div class="bl-empty">No function variable records available for this job yet.</div>';



        const filterText = (state.varFilter || '').toLowerCase().trim();

        const kindFilter = state.varKindFilter || 'all';



        const filtered = vars.filter(v => {

            if (kindFilter === 'arg' && !v.argument) return false;

            if (kindFilter === 'local' && v.argument) return false;

            if (kindFilter === 'renamed' && !v.user_name) return false;

            if (filterText) {

                const combined = `${v.name || ''} ${v.function_name || ''} ${v.function_address || ''} ${v.type || ''} ${v.location || ''}`.toLowerCase();

                return combined.includes(filterText);

            }

            return true;

        });



        return `<div>

            <div class="bl-tab-search-bar">

                <div class="bl-search-input-wrap">

                    <span class="material-symbols-outlined" aria-hidden="true">search</span>

                    <input type="text" id="bl-var-search" value="${esc(state.varFilter)}" placeholder="Filter variables by name, function, type, or stack offset...">

                </div>

                <select id="bl-var-kind-filter" class="bl-filter-select">

                    <option value="all" ${kindFilter === 'all' ? 'selected' : ''}>All Variables (${vars.length})</option>

                    <option value="arg" ${kindFilter === 'arg' ? 'selected' : ''}>Parameters / Arguments</option>

                    <option value="local" ${kindFilter === 'local' ? 'selected' : ''}>Local Variables</option>

                    <option value="renamed" ${kindFilter === 'renamed' ? 'selected' : ''}>AI Renamed Only</option>

                </select>

                <small style="color: var(--text-muted); font-size: .72rem;">Showing ${filtered.length} of ${vars.length}</small>

            </div>

            <div class="bl-table-wrap">

                <table class="bl-data-table">

                    <thead>

                        <tr>

                            <th>Function</th>

                            <th>Variable Name</th>

                            <th>Type</th>

                            <th>Location / Offset</th>

                            <th>Kind</th>

                            <th>AI Renamed</th>

                        </tr>

                    </thead>

                    <tbody>

                        ${filtered.slice(0, 300).map(v => {

                            return `<tr>

                                <td>

                                    <strong>${esc(v.function_name || '')}</strong>

                                    <small class="bl-mono" style="display: block; color: var(--text-muted);">${esc(v.function_address || '')}</small>

                                </td>

                                <td><strong>${esc(v.name || '')}</strong></td>

                                <td class="bl-mono" style="color: #cbd5e1;">${esc(v.type || 'unknown')}</td>

                                <td class="bl-mono">${esc(v.location || '—')}</td>

                                <td><span class="bl-badge" style="background: rgba(255,255,255,.07);">${v.argument ? 'Argument' : 'Local'}</span></td>

                                <td>${v.user_name ? '<span class="bl-renamed-tag"><span class="material-symbols-outlined" aria-hidden="true">auto_awesome</span> Yes</span>' : '<span style="color: var(--text-muted);">Default</span>'}</td>

                            </tr>`;

                        }).join('')}

                    </tbody>

                </table>

            </div>

        </div>`;

    }



    function renderTabIdaLog(job) {

        const logData = state.idaLogs[slot(job.job_id)];

        if (!logData) {

            loadIdaLog(job.job_id);

            return '<div class="bl-empty"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Loading IDA / Engine log...</div>';

        }

        const text = logData.content || '';

        const filter = (state.idaLogFilter || '').toLowerCase();

        let lines = text.split('\n');



        // Optional filter for headless Qt plugin import noise

        if (state.idaFilterNoise) {

            lines = lines.filter(l => {

                const low = l.toLowerCase();

                return !(

                    low.includes('pyside6 can only be used from the gui version of ida') ||

                    low.includes('name \'qtwidgets\' is not defined') ||

                    low.includes('_verify_prerequisites()') ||

                    low.includes('from pyqt5 import') ||

                    low.includes('import pyqt5') ||

                    low.includes('import pyside6') ||

                    low.includes('rikugan_plugin.py') ||

                    low.includes('apply_callee_type_ex.py') ||

                    low.includes('comida.py') ||

                    low.includes('auto_re.py') ||

                    low.includes('findfuncmain.py') ||

                    low.includes('idafind.py') ||

                    low.includes('showcomments.py') ||

                    low.includes('cvutils-') ||

                    low.includes('dereferencing')

                );

            });

        }



        const filtered = filter ? lines.filter(l => l.toLowerCase().includes(filter)) : lines;



        const highlighted = filtered.map((line, idx) => {

            let cls = '';

            const low = line.toLowerCase();

            if (low.includes('error') || low.includes('traceback') || low.includes('exception')) cls = 'bl-log-err';

            else if (low.includes('warning')) cls = 'bl-log-warn';

            else if (line.includes('OMNI_EVENT')) cls = 'bl-log-omni';

            return `<div class="${cls}"><span class="bl-log-time" style="user-select: none; margin-right: 8px;">${idx + 1}</span>${esc(line)}</div>`;

        }).join('');



        return `<div>

            <div class="bl-ida-banner">

                <span class="material-symbols-outlined" aria-hidden="true">info</span>

                <span><strong>Headless Mode Execution:</strong> IDA Pro runs batch analysis via <code>idat.exe</code> (console mode). Interactive GUI plugins requiring a desktop Qt window (PySide6 / PyQt5) are skipped by IDA and do not affect analysis or Hex-Rays decompilation.</span>

            </div>

            <div class="bl-tab-search-bar">

                <div class="bl-search-input-wrap">

                    <span class="material-symbols-outlined" aria-hidden="true">search</span>

                    <input type="text" id="bl-ida-filter" value="${esc(state.idaLogFilter)}" placeholder="Filter IDA / engine log lines...">

                </div>

                <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap;">

                    <label style="display: flex; align-items: center; gap: 5px; font-size: .75rem; color: #bae6fd; cursor: pointer;" title="Hide non-critical Qt GUI plugin startup errors caused by running headlessly">

                        <input type="checkbox" id="bl-ida-filter-noise" ${state.idaFilterNoise ? 'checked' : ''}> Hide GUI Plugin Noise

                    </label>

                    <label style="display: flex; align-items: center; gap: 5px; font-size: .75rem; color: var(--text-muted); cursor: pointer;">

                        <input type="checkbox" id="bl-ida-autoscroll" ${state.idaAutoScroll ? 'checked' : ''}> Auto-scroll

                    </label>

                    <button type="button" class="btn-secondary bl-sm-btn" id="bl-ida-refresh"><span class="material-symbols-outlined" aria-hidden="true">refresh</span> Refresh</button>

                    <button type="button" class="btn-secondary bl-sm-btn" id="bl-ida-copy"><span class="material-symbols-outlined" aria-hidden="true">content_copy</span> Copy Log</button>

                </div>

            </div>

            <div class="bl-console dark-scroll" id="bl-ida-log-view">${highlighted || '<span style="color: var(--text-muted);">No log output recorded yet.</span>'}</div>

        </div>`;

    }



    function renderTabReports(job, reports) {

        if (!reports.length) {

            return `<div class="bl-empty" style="padding: 40px 20px;">

                <span class="material-symbols-outlined" style="font-size: 2.5rem; margin-bottom: 12px; color: var(--accent); opacity: 0.8;" aria-hidden="true">inventory_2</span>

                <h3>No Deliverables Available Yet</h3>

                <p>Run analysis with <strong>Analyze AI Workspace</strong> enabled to generate interactive reports, PDFs, and enriched IDB databases.</p>

            </div>`;

        }



        // Collect unique companion files across reports

        const companionsMap = new Map();

        reports.forEach(r => {

            (r.companion_files || []).forEach(comp => {

                if (!companionsMap.has(comp.name)) companionsMap.set(comp.name, comp);

            });

        });

        const allCompanions = Array.from(companionsMap.values());

        const totalCompanions = allCompanions.length;

        const hasAnyAttr = reports.some(r => r.has_attribution);

        const primaryAttr = reports.find(r => r.has_attribution && r.attribution_hypothesis);



        return `<div class="bl-deliverables-portal">

            <!-- Header & Deliverable Stats Banner -->

            <div class="bl-deliv-header">

                <div class="bl-deliv-title-group">

                    <div class="bl-deliv-icon-badge">

                        <span class="material-symbols-outlined" aria-hidden="true">archive</span>

                    </div>

                    <div>

                        <h2>Intelligence Deliverables & Reports</h2>

                        <p>Publication-grade research dossiers, annotated reverse engineering databases, and threat attribution assessments.</p>

                    </div>

                </div>

                <div class="bl-deliv-stats">

                    <div class="bl-deliv-stat-chip">

                        <span class="bl-deliv-stat-val">${reports.length}</span>

                        <span class="bl-deliv-stat-lbl">Reports</span>

                    </div>

                    <div class="bl-deliv-stat-chip">

                        <span class="bl-deliv-stat-val">${totalCompanions}</span>

                        <span class="bl-deliv-stat-lbl">Databases</span>

                    </div>

                    <div class="bl-deliv-stat-chip bl-stat-accent">

                        <span class="bl-deliv-stat-val"><span class="material-symbols-outlined" aria-hidden="true">security</span></span>

                        <span class="bl-deliv-stat-lbl">${hasAnyAttr ? 'Attributed' : 'Verified'}</span>

                    </div>

                </div>

            </div>



            <!-- Deliverable Dossier Cards (one per sample/report) -->

            ${reports.map((rep, repIdx) => {

                const sampleName = rep.sample_name || rep.name || '';

                const sample = (job.samples || [])[rep.sample_index] || {};

                const htmlUrl = `${API_BASE}/api/binary-lab/jobs/${encodeURIComponent(job.job_id)}/artifacts/${rep.path.split('/').map(encodeURIComponent).join('/')}`;

                const pdfUrl = rep.pdf_path ? `${API_BASE}/api/binary-lab/jobs/${encodeURIComponent(job.job_id)}/artifacts/${rep.pdf_path.split('/').map(encodeURIComponent).join('/')}` : null;

                const mdUrl = rep.md_path ? `${API_BASE}/api/binary-lab/jobs/${encodeURIComponent(job.job_id)}/artifacts/${rep.md_path.split('/').map(encodeURIComponent).join('/')}` : null;

                const attrUrl = rep.attribution_report_path ? `${API_BASE}/api/binary-lab/jobs/${encodeURIComponent(job.job_id)}/artifacts/${rep.attribution_report_path.split('/').map(encodeURIComponent).join('/')}` : null;

                const confLower = (rep.attribution_confidence || '').toLowerCase();



                return `<div class="bl-deliv-hero-card">

                    <!-- Hero Top Header -->

                    <div class="bl-deliv-hero-top">

                        <div class="bl-deliv-hero-meta">

                            <div class="bl-deliv-tag-row">

                                <span class="bl-badge-deliv-target"><span class="material-symbols-outlined" aria-hidden="true">track_changes</span> Target Binary</span>

                                <span class="bl-badge-deliv-fmt">${esc(sample.file_type || sample.kind || 'PE Executable')}</span>

                                ${sample.size ? `<span class="bl-badge-deliv-size">${fmtBytes(sample.size)}</span>` : ''}

                            </div>

                            <h3 class="bl-deliv-hero-title">${esc(rep.title || `${sample.name || 'Binary'} Malware Analysis & Intelligence Report`)}</h3>

                            <div class="bl-deliv-hashes">

                                ${sample.sha256 ? `<span class="bl-hash-tag" title="Click to copy SHA-256" onclick="navigator.clipboard.writeText('${esc(sample.sha256)}'); showNotification('Copied SHA256');"><span class="material-symbols-outlined" aria-hidden="true">content_copy</span> SHA256: <code>${esc(sample.sha256.substring(0, 24))}...</code></span>` : ''}

                                ${sample.md5 ? `<span class="bl-hash-tag" title="Click to copy MD5" onclick="navigator.clipboard.writeText('${esc(sample.md5)}'); showNotification('Copied MD5');"><span class="material-symbols-outlined" aria-hidden="true">content_copy</span> MD5: <code>${esc(sample.md5)}</code></span>` : ''}

                            </div>

                        </div>

                        <div class="bl-deliv-hero-actions">

                            <a class="btn-primary bl-deliv-main-btn" href="${htmlUrl}" target="_blank" title="Open report directly in a new browser tab without downloading">

                                <span class="material-symbols-outlined" aria-hidden="true">open_in_new</span> Open in Browser

                            </a>

                            <a class="btn-secondary bl-deliv-dl-btn" href="${htmlUrl}?download=1" download title="Download HTML report to disk">

                                <span class="material-symbols-outlined" aria-hidden="true">download</span> Download

                            </a>

                            <button type="button" class="btn-secondary bl-deliv-preview-btn" data-preview-idx="${repIdx}" data-preview-url="${htmlUrl}" title="Toggle interactive preview right below">

                                <span class="material-symbols-outlined" aria-hidden="true">visibility</span> Quick Preview

                            </button>

                        </div>

                    </div>



                    <!-- Threat Attribution Callout Box -->

                    ${rep.has_attribution ? `

                    <div class="bl-deliv-attrib-box">

                        <div class="bl-deliv-attrib-badge">

                            <span class="material-symbols-outlined" aria-hidden="true">security</span>

                            <span>6-Category Threat Attribution Assessment</span>

                        </div>

                        <div class="bl-deliv-attrib-content">

                            <div class="bl-deliv-attrib-actor">

                                <label>Attributed Threat Actor / Tooling Hypothesis</label>

                                <strong>${esc(rep.attribution_hypothesis || 'No hypothesis stated')}</strong>

                            </div>

                            <div class="bl-deliv-attrib-confidence">

                                <label>Assessment Confidence</label>

                                <span class="bl-conf-pill ${esc(confLower)}">

                                    <span class="material-symbols-outlined" aria-hidden="true">${confLower === 'high' ? 'check_circle' : (confLower === 'moderate' ? 'error' : 'help')}</span>

                                    ${esc(rep.attribution_confidence || 'NOT STATED')}

                                </span>

                            </div>

                        </div>

                    </div>` : ''}



                    <!-- Deliverable Document Formats Grid -->

                    <div class="bl-deliv-formats-grid">

                        ${rep.has_report !== false ? `<!-- Format 1: Interactive HTML -->

                        <div class="bl-deliv-format-card">

                            <div class="bl-dfc-head">

                                <div class="bl-format-icon html"><span class="material-symbols-outlined" aria-hidden="true">code</span></div>

                                <span class="bl-dfc-badge-pill html">Interactive HTML</span>

                            </div>

                            <div class="bl-dfc-body">

                                <h4 class="bl-dfc-title">Interactive Omni Report</h4>

                                <p class="bl-dfc-desc">Dynamic web intelligence dossier with call graphs, decompiled syntax, string xrefs, and MITRE ATT&CK.</p>

                            </div>

                            <div class="bl-dfc-meta">

                                <span><span class="material-symbols-outlined" aria-hidden="true">draft</span> <code>report.html</code></span>

                                <span>·</span>

                                <span>${fmtBytes(rep.size)}</span>

                            </div>

                            <div class="bl-dfc-actions">

                                <a class="btn-primary bl-sm-btn" href="${htmlUrl}" target="_blank" title="View interactive report in browser">

                                    <span class="material-symbols-outlined" aria-hidden="true">open_in_new</span> Open in Browser

                                </a>

                                <a class="btn-secondary bl-sm-btn" href="${htmlUrl}?download=1" download title="Download HTML file">

                                    <span class="material-symbols-outlined" aria-hidden="true">download</span> Download

                                </a>

                            </div>

                        </div>` : `<div class="bl-deliv-format-card">
                            <div class="bl-dfc-head">
                                <div class="bl-format-icon html"><span class="material-symbols-outlined" aria-hidden="true">deployed_code</span></div>
                                <span class="bl-dfc-badge-pill html">Database &amp; Workspace</span>
                            </div>
                            <div class="bl-dfc-body">
                                <h4 class="bl-dfc-title">Non-Report Deliverables</h4>
                                <p class="bl-dfc-desc">No HTML/Markdown report was generated for this run. Download preserved databases (${esc((rep.companion_files || []).map(f => f.name).join(', ') || 'none')}) or browse the exported workspace below.</p>
                            </div>
                        </div>`}



                        <!-- Format 2: Vector PDF -->

                        ${pdfUrl ? `

                        <div class="bl-deliv-format-card">

                            <div class="bl-dfc-head">

                                <div class="bl-format-icon pdf"><span class="material-symbols-outlined" aria-hidden="true">picture_as_pdf</span></div>

                                <span class="bl-dfc-badge-pill pdf">Vector PDF</span>

                            </div>

                            <div class="bl-dfc-body">

                                <h4 class="bl-dfc-title">Printable Executive Dossier</h4>

                                <p class="bl-dfc-desc">Vector-rendered executive intelligence brief ready for legal forensic records and stakeholder briefings.</p>

                            </div>

                            <div class="bl-dfc-meta">

                                <span><span class="material-symbols-outlined" aria-hidden="true">picture_as_pdf</span> <code>report.pdf</code></span>

                                <span>·</span>

                                <span>Publication Grade</span>

                            </div>

                            <div class="bl-dfc-actions">

                                <a class="btn-primary bl-sm-btn" href="${pdfUrl}" target="_blank" title="View PDF directly in browser">

                                    <span class="material-symbols-outlined" aria-hidden="true">picture_as_pdf</span> Open in Browser

                                </a>

                                <a class="btn-secondary bl-sm-btn" href="${pdfUrl}?download=1" download title="Download PDF file">

                                    <span class="material-symbols-outlined" aria-hidden="true">download</span> Download

                                </a>

                            </div>

                        </div>` : ''}



                        <!-- Format 3: Raw Markdown -->

                        ${mdUrl ? `

                        <div class="bl-deliv-format-card">

                            <div class="bl-dfc-head">

                                <div class="bl-format-icon md"><span class="material-symbols-outlined" aria-hidden="true">article</span></div>

                                <span class="bl-dfc-badge-pill md">Markdown</span>

                            </div>

                            <div class="bl-dfc-body">

                                <h4 class="bl-dfc-title">Technical Markdown Notes</h4>

                                <p class="bl-dfc-desc">Structured analyst markdown report with function triage tables and observable IOC indicators.</p>

                            </div>

                            <div class="bl-dfc-meta">

                                <span><span class="material-symbols-outlined" aria-hidden="true">article</span> <code>report.md</code></span>

                                <span>·</span>

                                <span>Technical Notes</span>

                            </div>

                            <div class="bl-dfc-actions">

                                <a class="btn-primary bl-sm-btn" href="${mdUrl}" target="_blank" title="View markdown in new browser tab">

                                    <span class="material-symbols-outlined" aria-hidden="true">open_in_new</span> Open in Browser

                                </a>

                                <a class="btn-secondary bl-sm-btn" href="${mdUrl}?download=1" download title="Download markdown file">

                                    <span class="material-symbols-outlined" aria-hidden="true">download</span> Download

                                </a>

                            </div>

                        </div>` : ''}



                        <!-- Format 4: Threat Attribution Raw Report (if available) -->

                        ${attrUrl ? `

                        <div class="bl-deliv-format-card">

                            <div class="bl-dfc-head">

                                <div class="bl-format-icon attr"><span class="material-symbols-outlined" aria-hidden="true">security</span></div>

                                <span class="bl-dfc-badge-pill attr">Attribution</span>

                            </div>

                            <div class="bl-dfc-body">

                                <h4 class="bl-dfc-title">Attribution Dossier</h4>

                                <p class="bl-dfc-desc">Raw 6-category threat attribution synthesis, IOC lookup records, and diamond model pivots.</p>

                            </div>

                            <div class="bl-dfc-meta">

                                <span><span class="material-symbols-outlined" aria-hidden="true">security</span> <code>threat_attribution_result.md</code></span>

                                <span>·</span>

                                <span>OSINT Synthesis</span>

                            </div>

                            <div class="bl-dfc-actions">

                                <a class="btn-primary bl-sm-btn" href="${attrUrl}" target="_blank" title="View attribution dossier in new browser tab">

                                    <span class="material-symbols-outlined" aria-hidden="true">open_in_new</span> Open in Browser

                                </a>

                                <a class="btn-secondary bl-sm-btn" href="${attrUrl}?download=1" download title="Download dossier file">

                                    <span class="material-symbols-outlined" aria-hidden="true">download</span> Download

                                </a>

                            </div>

                        </div>` : ''}

                    </div>



                    <!-- Inline Interactive Preview Container -->

                    <div class="bl-deliv-inline-preview" id="bl-deliv-preview-${repIdx}" style="display: none;">

                        <div class="bl-preview-bar">

                            <span><span class="material-symbols-outlined" aria-hidden="true">visibility</span> Inline Interactive Preview: ${esc(rep.title || rep.name)}</span>

                            <button type="button" class="bl-preview-close-btn" data-close-preview="${repIdx}"><span class="material-symbols-outlined" aria-hidden="true">close</span> Close Preview</button>

                        </div>

                        <iframe class="bl-deliv-iframe" id="bl-deliv-iframe-${repIdx}" src="about:blank" sandbox></iframe>

                    </div>

                </div>`;

            }).join('')}



            <!-- Enriched IDBs & Reverse Engineering Databases Section -->

            <div class="bl-deliv-companions-section">

                <div class="bl-section-heading">

                    <div class="bl-heading-icon"><span class="material-symbols-outlined" aria-hidden="true">database</span></div>

                    <div>

                        <h3>Enriched IDBs & Reverse Engineering Databases</h3>

                        <p>Ready-to-inspect disassembler databases with AI-recovered subroutine names, variables, and type annotations.</p>

                    </div>

                </div>



                <div class="bl-companions-grid">

                    ${allCompanions.map(comp => {

                        const compUrl = `${API_BASE}/api/binary-lab/jobs/${encodeURIComponent(job.job_id)}/artifacts/${comp.path.split('/').map(encodeURIComponent).join('/')}`;

                        const nameLower = comp.name.toLowerCase();

                        const isYara = nameLower.endsWith('.yar') || nameLower.endsWith('.yara');

                        const isAnalyzed = nameLower.startsWith('analyzed');

                        const isOriginal = nameLower.startsWith('original');

                        const isZip = nameLower.endsWith('.zip');

                        const badgeText = isYara ? 'YARA Rule' : (isAnalyzed ? 'Enriched Database' : (isOriginal ? 'Baseline IDB' : (isZip ? 'Archive' : 'Database')));

                        const descText = isYara 
                            ? 'Production-ready YARA detection rule targeting distinctive indicators, strings, and binary structures.'
                            : (isAnalyzed 
                                ? 'Annotated IDA database with LLM recovered function prototypes, variable names, and triage scores.'
                                : (isOriginal 
                                    ? 'Pristine baseline IDA disassembly database before automated AI enrichment.' 
                                    : 'Reverse engineering database file produced during headless analysis.'));

                        const metaText = isYara 
                            ? `${fmtBytes(comp.size)} · Detection Engineering Signature`
                            : `${fmtBytes(comp.size)} · ${isAnalyzed ? 'IDA Pro Enriched Database' : (isOriginal ? 'Baseline Disassembly Database' : 'Database Archive')}`;

                        const iconClass = isYara ? 'verified_user' : (isZip ? 'folder_zip' : 'database');

                        return `<div class="bl-companion-card ${isZip ? 'is-zip' : (isYara ? 'is-yara' : '')}">

                            <div class="bl-comp-icon">

                                <span class="material-symbols-outlined" aria-hidden="true">${iconClass}</span>

                            </div>

                            <div class="bl-comp-info">

                                <h4><span>${esc(comp.name)}</span> <span class="bl-comp-badge">${badgeText}</span></h4>

                                <p>${descText}</p>

                                <div class="bl-comp-meta">${metaText}</div>

                            </div>

                            <a class="btn-secondary bl-sm-btn" href="${compUrl}" download>

                                <span class="material-symbols-outlined" aria-hidden="true">download</span> Download

                            </a>

                        </div>`;

                    }).join('')}



                    <!-- Full Workspace Archive ZIP -->

                    <div class="bl-companion-card is-zip">

                        <div class="bl-comp-icon"><span class="material-symbols-outlined" aria-hidden="true">folder_zip</span></div>

                        <div class="bl-comp-info">

                            <h4><span>Full AI Workspace (.ZIP)</span> <span class="bl-comp-badge" style="background: rgba(251, 191, 36, 0.15); color: #fbbf24; border-color: rgba(251, 191, 36, 0.3);">Full Bundle</span></h4>

                            <p>Complete workspace directory with all JSON catalogs, source trees, CFGs, and runbooks.</p>

                            <div class="bl-comp-meta">Direct Engine Export Package</div>

                        </div>

                        <a class="btn-secondary bl-sm-btn" href="${API_BASE}/api/binary-lab/jobs/${encodeURIComponent(job.job_id)}/download" target="_blank">

                            <span class="material-symbols-outlined" aria-hidden="true">download</span> Download ZIP

                        </a>

                    </div>

                </div>

            </div>

        </div>`;

    }



    function renderTabEvents(events) {

        return `<div class="bl-events" style="max-height: 480px;">${events.map(event => {

            const d = event.data || {};

            let msg = event.message || d.message || event.status || event.stage || '';

            if (event.kind === 'ida_log_line' && d.line && d.line.includes('OMNI_EVENT')) {

                try {

                    const parsed = JSON.parse(d.line.split('OMNI_EVENT')[1]);

                    msg = `[${parsed.stage || 'step'}] ${parsed.message || ''} ${parsed.current ? `(${parsed.current}/${parsed.total})` : ''}`;

                } catch (_) {}

            }

            return `<div>

                <time>${esc(event.time)}</time>

                <b>${esc(event.kind)}</b>

                <span>${esc(msg)}</span>

            </div>`;

        }).join('') || '<span>No events recorded yet.</span>'}</div>`;

    }



    async function loadMarkdownReport() {

        if (!state.selectedJob) return;

        const job = state.jobs.find(j => j.job_id === state.selectedJob);

        if (!job) return;

        const reports = job.reports || [];

        const sampleIdx = state.activeSampleIndex || 0;

        const sample = (job.samples || [])[sampleIdx] || (job.samples || [])[0] || {};

        const sampleName = sample.name || '';

        const sampleHash = (sample.sha256 || '').substring(0, 12);



        const own = ofSample(reports, sample, job);
        let sRep = own.find(r => r.is_html);

        if (!sRep) sRep = own[0];

        if (!sRep) return;



        const mdRel = sRep.md_path || sRep.path.replace(/\.html?$/i, '.md');

        const container = document.getElementById('bl-analysis-md-view');

        if (!container) return;
        const cacheKey = JSON.stringify([job.job_id, sampleIdx, sample.sha256, mdRel]);
        const stillSelected = () => state.selectedJob === job.job_id
            && state.activeSampleIndex === sampleIdx
            && container.isConnected
            && state.jobTab === 'analysis' && state.analysisMode === 'md';
        const show = async text => {
            const pre = document.createElement('pre');
            pre.style.whiteSpace = 'pre-wrap';
            pre.textContent = text;
            container.replaceChildren(pre);
            const matches = [...new Set(text.match(/\b0x[0-9a-f]+\b/gi) || [])].slice(0, 50);
            if (!matches.length) return;
            const data = await request(`/api/binary-lab/jobs/${encodeURIComponent(job.job_id)}/catalogs?sample_index=${sampleIdx}`);
            if (!stillSelected()) return;
            const cited = new Set(matches.map(address => address.toLowerCase()));
            const navigation = document.createElement('div');
            for (const fn of (data.functions || [])) {
                const address = String(fn.address || '');
                if (!cited.delete(address.toLowerCase())) continue;
                const button = document.createElement('button');
                button.type = 'button';
                button.className = 'btn-secondary bl-sm-btn';
                button.textContent = `Open ${fn.name || 'function'} at ${address}`;
                button.addEventListener('click', () => {
                    window.openBinaryReversingEvidence({ jobId: job.job_id, sampleIndex: sampleIdx, address });
                });
                navigation.append(button);
            }
            if (navigation.childNodes.length) container.prepend(navigation);
        };



        if (state.analysisMarkdownCache[cacheKey]) {

            show(state.analysisMarkdownCache[cacheKey]).catch(() => {});

            return;

        }



        try {

            const res = await fetch(`${API_BASE}/api/binary-lab/jobs/${encodeURIComponent(job.job_id)}/artifacts/${mdRel.split('/').map(encodeURIComponent).join('/')}`);

            if (!res.ok) throw new Error(`HTTP ${res.status}`);

            const text = await res.text();

            state.analysisMarkdownCache[cacheKey] = text;

            if (stillSelected()) {

                show(text).catch(() => {});

            }

        } catch (err) {

            if (stillSelected()) container.innerHTML = `<div class="bl-empty" style="color: #f87171;">Failed to load markdown: ${esc(err.message)}</div>`;

        }

    }



    async function loadCatalogs(jobId, sampleIndex = (state.activeSampleIndex || 0)) {

        try {

            const data = await request(`/api/binary-lab/jobs/${encodeURIComponent(jobId)}/catalogs?sample_index=${encodeURIComponent(sampleIndex)}`);

            state.catalogs[slot(jobId, sampleIndex)] = data;
            if (jobId !== state.selectedJob || sampleIndex !== (state.activeSampleIndex || 0)) return;

            const fnPill = document.getElementById('bl-tab-fn-pill');

            if (fnPill && data.functions) fnPill.textContent = data.functions.length;

            const varPill = document.getElementById('bl-tab-var-pill');

            if (varPill && data.variables) varPill.textContent = data.variables.length;

            if (['functions', 'variables'].includes(state.jobTab)) render();

        } catch (error) {
            if (state.catalogs[slot(jobId, sampleIndex)]) return;
            state.catalogs[slot(jobId, sampleIndex)] = { functions: [], variables: [] };
            showNotification(`The function catalog could not be loaded: ${error.message}`);
            render();
        }

    }



    async function loadIdaLog(jobId, sampleIndex = (state.activeSampleIndex || 0)) {

        try {

            const data = await request(`/api/binary-lab/jobs/${encodeURIComponent(jobId)}/ida-log?sample_index=${encodeURIComponent(sampleIndex)}`);

            state.idaLogs[slot(jobId, sampleIndex)] = data;
            if (jobId !== state.selectedJob || sampleIndex !== (state.activeSampleIndex || 0)) return;

            if (state.jobTab === 'ida-log') {

                render();

                if (state.idaAutoScroll) {

                    const el = document.getElementById('bl-ida-log-view');

                    if (el) el.scrollTop = el.scrollHeight;

                }

            }

        } catch (error) {
            if (state.idaLogs[slot(jobId, sampleIndex)]) return;
            state.idaLogs[slot(jobId, sampleIndex)] = { content: `The log could not be loaded: ${error.message}` };
            render();
        }

    }



    function providerOptions(selected = null) {

        const sel = selected || state.settings.provider || 'OpenAI';

        return (state.settings.providers || []).map(item => {

            const isCli = ['AntigravityCLI', 'ChatGPTAccount', 'ClaudeCode', 'CopilotCLI', 'OpenCode'].includes(item.id);

            const badge = isCli ? ' (CLI / Account)' : '';

            return `<option value="${esc(item.id)}" ${item.id === sel ? 'selected' : ''}>${esc(item.id)}${badge}</option>`;

        }).join('');

    }



    // ---- Reverse-engineering tools installer (progress bars) ----
    window.addEventListener('analysis-tools-changed', (e) => {
        if (state.settings && e.detail) state.settings.ida_path = e.detail.ida_path || state.settings.ida_path;
    });

    function renderSettings() {

        const s = state.settings;
        const windows = s.host_platform === 'win32';
        const macOS = s.host_platform === 'darwin';
        const host = windows ? 'Windows' : macOS ? 'macOS' : 'Linux';
        const examples = windows ? {
            ida: 'C:\\Program Files\\IDA Professional 9.3\\idat.exe',
            ghidra: 'C:\\Tools\\ghidra\\support\\analyzeHeadless.bat',
            goresym: 'C:\\Tools\\GoReSym.exe',
            ilspy: 'C:\\Users\\analyst\\.dotnet\\tools\\ilspycmd.exe',
        } : {
            ida: macOS ? '/Applications/IDA Professional 9.3/idat.app/Contents/MacOS/idat' : '/opt/idapro-9.3/idat',
            ghidra: '/opt/ghidra/support/analyzeHeadless',
            goresym: '/usr/local/bin/GoReSym',
            ilspy: macOS ? '/Users/analyst/.dotnet/tools/ilspycmd' : '/home/analyst/.dotnet/tools/ilspycmd',
        };
        const ilspyInstall = 'dotnet tool install --global ilspycmd --version ' + s.ilspycmd_version;

        return `<form id="bl-settings" class="bl-grid">
            <section class="bl-card bl-card-wide"><div class="bl-card-head"><div><h2>Analysis Tools</h2><p>Ghidra, GoReSym, ILSpyCmd, IDA Pro and their runtimes are installed in Analysis Tools settings (admin only).</p></div><span class="material-symbols-outlined" aria-hidden="true">download</span></div><button type="button" class="btn-secondary" id="bl-open-tools"><span class="material-symbols-outlined" aria-hidden="true">settings</span> Open Analysis Tools</button></section>

            <section class="bl-card bl-card-wide"><div class="bl-card-head"><div><h2>Engine and Disassemblers</h2><p>Runtime paths and execution controls for IDA Pro and Ghidra.</p></div><span class="material-symbols-outlined" aria-hidden="true">memory</span></div>

                <div class="bl-form-grid">

                    <label class="bl-field"><span>Default Disassembler</span><select id="bl-set-disassembler">

                        <option value="ida" ${(s.disassembler || 'ida') === 'ida' ? 'selected' : ''}>IDA Pro (Headless)</option>

                        <option value="ghidra" ${s.disassembler === 'ghidra' ? 'selected' : ''}>Ghidra (Headless)</option>

                        <option value="auto" ${s.disassembler === 'auto' ? 'selected' : ''}>Auto-detect (IDA or Ghidra)</option>

                    </select></label>

                    <label class="bl-field">

                        <span>IDA Pro headless executable</span>

                        <div class="bl-input-browse">

                            <input id="bl-set-ida" type="text" value="${esc(s.ida_path)}" placeholder="${esc(examples.ida)}">

                            ${windows ? `<button type="button" class="btn-secondary bl-browse-btn" id="bl-browse-ida" title="Browse for IDA Pro executable"><span class="material-symbols-outlined" aria-hidden="true">folder_open</span> Browse</button>` : ''}

                        </div>

                    </label>

                    <label class="bl-field">

                        <span>Ghidra headless launcher or install folder</span>

                        <div class="bl-input-browse">

                            <input id="bl-set-ghidra" type="text" value="${esc(s.ghidra_path)}" placeholder="${esc(examples.ghidra)}">

                            ${windows ? `<button type="button" class="btn-secondary bl-browse-btn" id="bl-browse-ghidra-folder" title="Browse for Ghidra installation root folder"><span class="material-symbols-outlined" aria-hidden="true">folder</span> Folder</button>
                            <button type="button" class="btn-secondary bl-browse-btn" id="bl-browse-ghidra" title="Browse for the Ghidra headless launcher"><span class="material-symbols-outlined" aria-hidden="true">draft</span> File</button>` : ''}

                        </div>

                    </label>

                    <label class="bl-field">

                        <span>GoReSym executable</span>

                        <div class="bl-input-browse">

                            <input id="bl-set-goresym" type="text" value="${esc(s.goresym_path)}" placeholder="${esc(examples.goresym)}">

                            ${windows ? `<button type="button" class="btn-secondary bl-browse-btn" id="bl-browse-goresym" title="Browse for GoReSym executable"><span class="material-symbols-outlined" aria-hidden="true">folder_open</span> Browse</button>` : ''}

                        </div>

                    </label>

                    <label class="bl-field">

                        <span>ILSpyCmd executable or DLL</span>

                        <div class="bl-input-browse">

                            <input id="bl-set-ilspycmd" type="text" value="${esc(s.ilspycmd_path)}" placeholder="${esc(examples.ilspy)}">

                            ${windows ? `<button type="button" class="btn-secondary bl-browse-btn" id="bl-browse-ilspycmd" title="Browse for ILSpyCmd binary"><span class="material-symbols-outlined" aria-hidden="true">folder_open</span> Browse</button>` : ''}

                        </div>

                    </label>

                    ${field('bl-set-workers', 'Workers', s.workers, 'number', 'min="1" max="16"')}

                    ${field('bl-set-budget', 'Token budget', s.token_budget, 'number', 'min="0"')}

                </div>

                <p class="bl-engine-path-note">Enter paths on the machine running the MANTIS backend (${host}).${windows ? '' : ' Paste the full paths into the fields above.'}</p>
                <details class="bl-engine-guide">
                    <summary>Install analysis tools on ${host}</summary>
                    <p>Install IDA Pro or Ghidra for native binaries. Add GoReSym for Go symbol recovery in IDA and ILSpyCmd for .NET decompilation.</p>
                    <dl>
                        <div>
                            <dt>IDA Pro</dt>
                            <dd>Install the licensed ${host} build and configure IDAPython. Enter the path to <code>${windows ? 'idat.exe' : 'idat'}</code> or the <code>${windows ? 'idat64.exe' : 'idat64'}</code> binary if your version ships it. <a href="https://docs.hex-rays.com/getting-started/install-ida" target="_blank" rel="noopener noreferrer">IDA installation guide</a></dd>
                        </div>
                        <div>
                            <dt>Ghidra</dt>
                            <dd>Extract the release archive and install the JDK required by that release. Enter the install folder or <code>support/${windows ? 'analyzeHeadless.bat' : 'analyzeHeadless'}</code>. <a href="https://github.com/NationalSecurityAgency/ghidra/releases" target="_blank" rel="noopener noreferrer">Ghidra releases</a></dd>
                        </div>
                        <div>
                            <dt>GoReSym</dt>
                            <dd>Extract the ${host} release and enter the executable path.${windows ? '' : ' If needed, run <code>chmod +x ./GoReSym</code> from the extracted directory.'} <a href="https://github.com/mandiant/GoReSym/releases" target="_blank" rel="noopener noreferrer">GoReSym releases</a></dd>
                        </div>
                        <div>
                            <dt>ILSpyCmd</dt>
                            <dd>Install the <a href="https://dotnet.microsoft.com/en-us/download/dotnet/8.0" target="_blank" rel="noopener noreferrer">.NET 8 SDK</a>. Run this command under the account running MANTIS.
                                <code class="bl-engine-command">${esc(ilspyInstall)}</code>
                                Leave the path blank for auto-detection or enter the full path to the installed tool.
                            </dd>
                        </div>
                    </dl>
                </details>

            </section>

            ${renderAiProviderSection('bl-set', true)}

            <section class="bl-card bl-card-wide"><div class="bl-card-head"><div><h2>Default Pipeline</h2><p>Applied to each new job and still adjustable before launch.</p></div></div>${optionGrid('bl-set')}<div class="bl-inline-fields"><label class="bl-field"><span>.NET assemblies</span><select id="bl-set-dotnet"><option value="decompile" ${s.dotnet_mode === 'decompile' ? 'selected' : ''}>Decompile and export</option><option value="skip" ${s.dotnet_mode === 'skip' ? 'selected' : ''}>Skip</option></select></label></div></section>

            <section class="bl-card bl-card-wide bl-actions"><span id="bl-settings-note"></span><button class="btn-primary" type="submit"><span class="material-symbols-outlined" aria-hidden="true">save</span> Save Settings</button></section>

        </form>`;

    }



    function render() {

        document.querySelectorAll('[data-bl-view]').forEach(button => button.classList.toggle('active', button.dataset.blView === state.view));

        const count = document.getElementById('bl-job-count');

        if (count) count.textContent = state.jobs.length ? `(${state.jobs.length})` : '';

        renderStatus();

        const content = document.getElementById('bl-content');

        if (!content) return;

        content.innerHTML = state.view === 'jobs' ? renderJobs() : state.view === 'settings' ? renderSettings() : renderNew();

        bind();
        window.MantisAIGate?.apply();

    }



    async function startAnalysis() {

        const button = document.getElementById('bl-start');

        const files = document.getElementById('bl-files')?.files;

        const localPath = document.getElementById('bl-path')?.value.trim();

        if (!state.status.ida_available && !state.status.ghidra_available && !state.status.dotnet_available) {
            return showNotification('No analysis engine is configured. Please configure an engine under Settings.');
        }

        if ((!files || !files.length) && !localPath) return showNotification('Select files or enter a local path.');

        const run = runOverrides();
        const wantsAI = run.use_mantis_ai && (run.rename_functions || run.rename_variables || run.analyze_workspace || run.autonomous_investigation);
        if (wantsAI && window.MantisAIGate && !window.MantisAIGate.require(button, 'the selected AI analysis options', 'To continue without AI, turn off the renaming, workspace analysis, and investigation options.')) return;

        button.disabled = true;

        button.innerHTML = '<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Starting';

        try {

            let job;

            const settings = runOverrides();

            if (files?.length) {

                const form = new FormData();

                [...files].forEach(file => form.append('files', file));

                form.append('config', JSON.stringify({ ...settings, archive_password: document.getElementById('bl-archive-password')?.value || '' }));

                job = await request('/api/binary-lab/jobs/upload', { method: 'POST', body: form });

            } else {

                job = await request('/api/binary-lab/jobs/path', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ path: localPath, settings }) });

            }

            state.selectedJob = job.job_id;
            state.activeSampleIndex = 0;

            state.showArtifacts = false;

            state.view = 'jobs';

            await refreshJobs();

            showNotification('Binary analysis job started.', 'success');

        } catch (error) {

            showNotification(error.message, 'error');

            button.disabled = false;

            button.innerHTML = '<span class="material-symbols-outlined" aria-hidden="true">play_arrow</span> Start Analysis';

        }

    }



    async function saveEngineSettings(event) {

        event.preventDefault();

        const aiPayload = state.aiControllers['bl-set']
            ? state.aiControllers['bl-set'].getPayload()
            : { use_mantis_ai: Boolean(state.settings.use_mantis_ai) };

        const payload = {

            ...runOverrides('bl-set'),

            ...aiPayload,

            ida_path: document.getElementById('bl-set-ida')?.value || '',

            ghidra_path: document.getElementById('bl-set-ghidra')?.value || '',

            disassembler: document.getElementById('bl-set-disassembler')?.value || 'ida',

            goresym_path: document.getElementById('bl-set-goresym')?.value || '',

            ilspycmd_path: document.getElementById('bl-set-ilspycmd')?.value || '',

            workers: Number(document.getElementById('bl-set-workers')?.value || 3),

            token_budget: Number(document.getElementById('bl-set-budget')?.value || 0),

            dotnet_mode: document.getElementById('bl-set-dotnet')?.value || 'decompile'

        };

        try {

            state.settings = await request('/api/binary-lab/settings', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });

            state.status = await request('/api/binary-lab/status');

            render();

            showNotification('Binary Lab settings saved.', 'success');

        } catch (error) { showNotification(error.message, 'error'); }

    }



    async function refreshJobs(force = false) {

        try {

            const data = await request('/api/binary-lab/jobs?limit=100');

            const newJobs = Array.isArray(data.jobs) ? data.jobs : [];

            // Guard: don't wipe existing job list on a single transient read hiccup unless explicitly forced

            if (!force && newJobs.length === 0 && state.jobs.length > 0 && !state._explicitEmptyConfirmed) {

                state._explicitEmptyConfirmed = true;

                return;

            }

            state._explicitEmptyConfirmed = false;

            // The history has no events or reports. Keep the loaded ones until the job is read again.
            const open = state.jobs.find(job => job.job_id === state.selectedJob);
            state.jobs = newJobs.map(job => job.job_id === open?.job_id ? { ...open, ...job } : job);

            if (state.selectedJob && !state.jobs.some(job => job.job_id === state.selectedJob)) {

                state.selectedJob = state.jobs.length > 0 ? state.jobs[0].job_id : '';

            }

            if (!state.selectedJob && state.jobs.length > 0) {

                state.selectedJob = state.jobs[0].job_id;

            }

            if (state.selectedJob) {

                const index = state.jobs.findIndex(job => job.job_id === state.selectedJob);

                if (index >= 0) {

                    try {

                        state.jobs[index] = await request(`/api/binary-lab/jobs/${encodeURIComponent(state.selectedJob)}`);

                    } catch (_) {}

                }

            }

            if (state.view === 'jobs') {

                render();

                if (state.showArtifacts) {

                    await loadArtifacts();

                }

                if (state.jobTab === 'ida-log') loadIdaLog(state.selectedJob);
                else if (['functions', 'variables'].includes(state.jobTab)) loadCatalogs(state.selectedJob);

            } else {

                renderStatus();

                const count = document.getElementById('bl-job-count');

                if (count) count.textContent = state.jobs.length ? `(${state.jobs.length})` : '';

            }

        } catch (_) {}

    }



    async function loadArtifacts() {

        if (!state.selectedJob) return;

        const target = document.getElementById('bl-artifact-list');

        if (!target) return;

        try {

            const data = await request(`/api/binary-lab/jobs/${encodeURIComponent(state.selectedJob)}/artifacts`);

            const fileList = Array.isArray(data?.files) ? data.files : (Array.isArray(data?.files?.files) ? data.files.files : (Array.isArray(data) ? data : []));

            const fileIcon = (p) => {

                const lower = (p || '').toLowerCase();

                if (lower.endsWith('.html') || lower.endsWith('.htm')) return 'code';

                if (lower.endsWith('.pdf')) return 'picture_as_pdf';

                if (lower.includes('threat_attribution')) return 'security';

                if (lower.endsWith('.md')) return 'article';

                if (lower.endsWith('.i64') || lower.endsWith('.idb')) return 'database';

                return 'draft';

            };

            target.innerHTML = `<h3 class="bl-subhead">All Job Files (${fileList.length})</h3><div class="bl-artifacts">${fileList.map(file => `<a target="_blank" href="${API_BASE}/api/binary-lab/jobs/${encodeURIComponent(state.selectedJob)}/artifacts/${(file.path || '').split('/').map(encodeURIComponent).join('/')}"><span class="material-symbols-outlined" aria-hidden="true">${fileIcon(file.path || '')}</span><span>${esc(file.path || file.name || '')}</span><small>${fmtBytes(file.size || 0)}</small></a>`).join('') || '<span>No artifacts available yet.</span>'}</div>`;

        } catch (error) { 

            showNotification(error.message, 'error'); 

        }

    }



    function bind() {
        document.getElementById('bl-retry-report')?.addEventListener('click', async event => {
            const button = event.currentTarget;
            const jobId = state.selectedJob;
            const index = state.activeSampleIndex || 0;
            button.disabled = true;
            try {
                const confirmed = await window.mantisConfirm({
                    title: 'Generate an AI report',
                    message: 'Send bounded static analysis evidence to the configured AI provider. This reuses the existing workspace.',
                    confirmText: 'Generate report',
                });
                if (!confirmed) return;
                const job = await request(`/api/binary-lab/jobs/${encodeURIComponent(jobId)}/samples/${index}/report`, { method: 'POST' });
                state.jobs = state.jobs.map(item => item.job_id === jobId ? job : item);
                if (state.selectedJob === jobId) render();
            } catch (error) {
                showNotification(error.message, 'error');
            } finally {
                button.disabled = false;
            }
        });

        document.getElementById('bl-start')?.addEventListener('click', startAnalysis);

        document.querySelectorAll('[data-bl-ktip-archive]').forEach(form => form.addEventListener('submit', async event => {
            event.preventDefault();
            const key = sandboxKey('tip');
            if (!key) return showNotification(window.MantisApiKeysUI.keyState('tip', { browserOnly: true }).text);
            const fields = new FormData(form);
            const md5 = String(fields.get('md5')).trim();
            const kind = fields.get('kind');
            const button = form.querySelector('button');
            button.disabled = true;
            try {
                const path = [form.dataset.blKtipArchive, kind, md5].map(encodeURIComponent).join('/');
                const response = await fetch(`${API_BASE}/api/ktip/sandbox/${path}`, {headers: {'x-tip-key': key}});
                if (!response.ok) throw new Error((await response.json()).detail || 'Sample archive download failed.');
                const url = URL.createObjectURL(await response.blob());
                const link = document.createElement('a');
                link.href = url;
                link.download = `${md5}.zip`;
                document.body.appendChild(link);
                link.click();
                link.remove();
                setTimeout(() => URL.revokeObjectURL(url), 1000);
                showNotification('Kaspersky sample archive password: infected');
            } catch (error) {
                showNotification(error.message, 'error');
            } finally {
                button.disabled = false;
            }
        }));

        document.getElementById('bl-sandbox-vt')?.addEventListener('change', (event) => {
            document.getElementById('bl-sandbox-vt-mode').disabled = !event.target.checked;
        });

        document.querySelectorAll('[data-bl-switch]').forEach(btn => {
            btn.addEventListener('click', () => {
                state.view = btn.dataset.blSwitch;
                state.showArtifacts = false;
                render();
                if (state.view === 'jobs') refreshJobs();
            });
        });

        document.querySelectorAll('.bl-deliv-preview-btn').forEach(button => button.addEventListener('click', () => {
            const index = button.dataset.previewIdx;
            const preview = document.getElementById(`bl-deliv-preview-${index}`);
            const frame = document.getElementById(`bl-deliv-iframe-${index}`);
            if (!preview || !frame) return;
            const opening = preview.style.display === 'none';
            preview.style.display = opening ? 'block' : 'none';
            frame.src = opening ? (button.dataset.previewUrl || 'about:blank') : 'about:blank';
            button.innerHTML = opening
                ? '<span class="material-symbols-outlined" aria-hidden="true">visibility_off</span> Hide Preview'
                : '<span class="material-symbols-outlined" aria-hidden="true">visibility</span> Quick Preview';
        }));

        document.querySelectorAll('.bl-preview-close-btn').forEach(button => button.addEventListener('click', () => {
            const index = button.dataset.closePreview;
            const preview = document.getElementById(`bl-deliv-preview-${index}`);
            const frame = document.getElementById(`bl-deliv-iframe-${index}`);
            if (preview) preview.style.display = 'none';
            if (frame) frame.src = 'about:blank';
            const toggleBtn = document.querySelector(`.bl-deliv-preview-btn[data-preview-idx="${index}"]`);
            if (toggleBtn) {
                toggleBtn.innerHTML = '<span class="material-symbols-outlined" aria-hidden="true">visibility</span> Quick Preview';
            }
        }));

        const files = document.getElementById('bl-files');

        const dropZone = document.getElementById('bl-drop-zone');

        const updateFileSummary = () => {

            const summary = document.getElementById('bl-file-summary');

            const count = files?.files?.length || 0;

            if (summary) summary.textContent = count ? `${count} file${count === 1 ? '' : 's'} selected` : 'No files selected';

            dropZone?.classList.toggle('has-files', count > 0);

        };

        files?.addEventListener('change', updateFileSummary);

        ['dragenter', 'dragover'].forEach(name => dropZone?.addEventListener(name, event => {

            event.preventDefault();

            dropZone.classList.add('dragging');

        }));

        ['dragleave', 'drop'].forEach(name => dropZone?.addEventListener(name, event => {

            event.preventDefault();

            dropZone.classList.remove('dragging');

        }));

        dropZone?.addEventListener('drop', event => {

            if (files && event.dataTransfer?.files?.length) {

                files.files = event.dataTransfer.files;

                updateFileSummary();

            }

        });



        // Sync dependent checkboxes for both New Analysis ('bl-run') and Engine Settings ('bl-set')

        const syncDependencies = (prefix) => {

            const functions = document.getElementById(`${prefix}-rename-functions`);

            const addresses = document.getElementById(`${prefix}-rename-address`);

            const variables = document.getElementById(`${prefix}-rename-variables`);

            const workspace = document.getElementById(`${prefix}-workspace`);

            const analyze = document.getElementById(`${prefix}-analyze`);

            const disassembler = document.getElementById(`${prefix}-disassembler`);

            const autonomous = document.getElementById(`${prefix}-autonomous`);

            const isGhidra = (disassembler?.value === 'ghidra');

            // 1. Rename functions (IDA Pro only)
            if (functions) {
                if (isGhidra) {
                    if (functions.checked) functions.dataset.prevChecked = 'true';
                    functions.checked = false;
                    functions.disabled = true;
                    functions.closest('.bl-toggle')?.classList.add('disabled');
                    const hint = functions.closest('.bl-toggle')?.querySelector('small');
                    if (hint) hint.textContent = 'Unavailable with Ghidra; requires IDA Pro';
                    if (functions.closest('.bl-toggle')) functions.closest('.bl-toggle').title = 'In-database function renaming requires IDA Pro.';
                } else {
                    functions.disabled = false;
                    functions.closest('.bl-toggle')?.classList.remove('disabled');
                    if (functions.dataset.prevChecked === 'true') {
                        functions.checked = true;
                        delete functions.dataset.prevChecked;
                    }
                    const hint = functions.closest('.bl-toggle')?.querySelector('small');
                    if (hint) hint.textContent = 'LLM-assisted function naming';
                    if (functions.closest('.bl-toggle')) functions.closest('.bl-toggle').title = '';
                }
            }

            // 2. Include addresses (IDA Pro only, requires rename functions)
            if (addresses) {
                if (isGhidra) {
                    addresses.checked = false;
                    addresses.disabled = true;
                    addresses.closest('.bl-toggle')?.classList.add('disabled');
                    const hint = addresses.closest('.bl-toggle')?.querySelector('small');
                    if (hint) hint.textContent = 'Unavailable with Ghidra';
                } else {
                    addresses.disabled = !functions?.checked;
                    addresses.closest('.bl-toggle')?.classList.toggle('disabled', addresses.disabled);
                    const hint = addresses.closest('.bl-toggle')?.querySelector('small');
                    if (hint) hint.textContent = 'Append original address to names';
                }
            }

            // 3. Rename variables (IDA Pro only)
            if (variables) {
                if (isGhidra) {
                    if (variables.checked) variables.dataset.prevChecked = 'true';
                    variables.checked = false;
                    variables.disabled = true;
                    variables.closest('.bl-toggle')?.classList.add('disabled');
                    const hint = variables.closest('.bl-toggle')?.querySelector('small');
                    if (hint) hint.textContent = 'Unavailable with Ghidra; requires IDA Pro';
                    if (variables.closest('.bl-toggle')) variables.closest('.bl-toggle').title = 'In-database variable renaming requires IDA Pro.';
                } else {
                    variables.disabled = false;
                    variables.closest('.bl-toggle')?.classList.remove('disabled');
                    if (variables.dataset.prevChecked === 'true') {
                        variables.checked = true;
                        delete variables.dataset.prevChecked;
                    }
                    const hint = variables.closest('.bl-toggle')?.querySelector('small');
                    if (hint) hint.textContent = 'Recover meaningful local names';
                    if (variables.closest('.bl-toggle')) variables.closest('.bl-toggle').title = '';
                }
            }

            // 4. In-database investigation (IDA Pro only)
            if (autonomous) {
                if (isGhidra) {
                    if (autonomous.checked) autonomous.dataset.prevChecked = 'true';
                    autonomous.checked = false;
                    autonomous.disabled = true;
                    autonomous.closest('.bl-toggle')?.classList.add('disabled');
                    const hint = autonomous.closest('.bl-toggle')?.querySelector('small');
                    if (hint) hint.textContent = 'Unavailable with Ghidra Headless; requires IDA Pro';
                    if (autonomous.closest('.bl-toggle')) autonomous.closest('.bl-toggle').title = 'Agent-guided in-database investigation requires IDA Pro.';
                } else {
                    autonomous.disabled = false;
                    autonomous.closest('.bl-toggle')?.classList.remove('disabled');
                    if (autonomous.dataset.prevChecked === 'true') {
                        autonomous.checked = true;
                        delete autonomous.dataset.prevChecked;
                    }
                    const hint = autonomous.closest('.bl-toggle')?.querySelector('small');
                    if (hint) hint.textContent = 'Agent-guided IDA investigation';
                    if (autonomous.closest('.bl-toggle')) autonomous.closest('.bl-toggle').title = '';
                }
            }

            // 5. Workspace analysis requires workspace export
            if (analyze && workspace) {
                analyze.disabled = !workspace.checked;
                analyze.closest('.bl-toggle')?.classList.toggle('disabled', analyze.disabled);
            }

        };

        // Interactive side-by-side Disassembler Cards (IDA Pro vs Ghidra)
        document.querySelectorAll('.bl-disasm-card:not(.disabled)').forEach(card => {
            card.addEventListener('click', () => {
                const disasm = card.dataset.disasm;
                const hiddenInput = document.getElementById('bl-run-disassembler');
                if (!hiddenInput || hiddenInput.value === disasm) return;

                hiddenInput.value = disasm;

                document.querySelectorAll('.bl-disasm-card').forEach(c => {
                    const isActive = (c.dataset.disasm === disasm);
                    c.classList.toggle('active', isActive);
                    const radioIcon = c.querySelector('.bl-disasm-radio .material-symbols-outlined');
                    if (radioIcon) {
                        radioIcon.textContent = isActive ? 'radio_button_checked' : 'fiber_manual_record';
                    }
                });

                hiddenInput.dispatchEvent(new Event('change'));
            });
        });

        ['bl-run', 'bl-set'].forEach(prefix => {

            document.getElementById(`${prefix}-rename-functions`)?.addEventListener('change', () => syncDependencies(prefix));

            document.getElementById(`${prefix}-workspace`)?.addEventListener('change', () => syncDependencies(prefix));

            document.getElementById(`${prefix}-disassembler`)?.addEventListener('change', () => syncDependencies(prefix));

            syncDependencies(prefix);

        });



        // Browse buttons

        document.getElementById('bl-browse-path')?.addEventListener('click', async () => {

            const input = document.getElementById('bl-path');

            const btn = document.getElementById('bl-browse-path');

            if (!input || !btn) return;

            btn.disabled = true;

            try {

                const res = await request(`/api/binary-lab/select-folder?initial=${encodeURIComponent(input.value || '')}`);

                if (!res.cancelled && res.path) {

                    input.value = res.path;

                }

            } catch (err) {

                showNotification(err.message || 'Folder selection failed.');

            } finally {

                btn.disabled = false;

            }

        });



        document.getElementById('bl-browse-ida')?.addEventListener('click', async () => {

            const input = document.getElementById('bl-set-ida');

            const btn = document.getElementById('bl-browse-ida');

            if (!input || !btn) return;

            btn.disabled = true;

            try {

                const res = await request(`/api/binary-lab/select-ida?initial=${encodeURIComponent(input.value || '')}`);

                if (!res.cancelled && res.path) {

                    input.value = res.path;

                }

            } catch (err) {

                showNotification(err.message || 'File selection failed.');

            } finally {

                btn.disabled = false;

            }

        });



        const handleGhidraBrowse = async (mode = 'folder') => {

            const input = document.getElementById('bl-set-ghidra');

            const btn = document.getElementById(mode === 'file' ? 'bl-browse-ghidra' : 'bl-browse-ghidra-folder');

            if (!input || !btn) return;

            btn.disabled = true;

            try {

                const res = await request(`/api/binary-lab/select-ghidra?mode=${mode}&initial=${encodeURIComponent(input.value || '')}`);

                if (!res.cancelled && res.path) {

                    input.value = res.path;

                }

            } catch (err) {

                showNotification(err.message || 'Selection failed.');

            } finally {

                btn.disabled = false;

            }

        };



        document.getElementById('bl-browse-ghidra-folder')?.addEventListener('click', () => handleGhidraBrowse('folder'));

        document.getElementById('bl-browse-ghidra')?.addEventListener('click', () => handleGhidraBrowse('file'));



        document.getElementById('bl-browse-goresym')?.addEventListener('click', async () => {

            const input = document.getElementById('bl-set-goresym');

            const btn = document.getElementById('bl-browse-goresym');

            if (!input || !btn) return;

            btn.disabled = true;

            try {

                const res = await request(`/api/binary-lab/select-goresym?initial=${encodeURIComponent(input.value || '')}`);

                if (!res.cancelled && res.path) {

                    input.value = res.path;

                }

            } catch (err) {

                showNotification(err.message || 'File selection failed.');

            } finally {

                btn.disabled = false;

            }

        });



        document.getElementById('bl-browse-ilspycmd')?.addEventListener('click', async () => {

            const input = document.getElementById('bl-set-ilspycmd');

            const btn = document.getElementById('bl-browse-ilspycmd');

            if (!input || !btn) return;

            btn.disabled = true;

            try {

                const res = await request(`/api/binary-lab/select-ilspycmd?initial=${encodeURIComponent(input.value || '')}`);

                if (!res.cancelled && res.path) {

                    input.value = res.path;

                }

            } catch (err) {

                showNotification(err.message || 'File selection failed.');

            } finally {

                btn.disabled = false;

            }

        });



        const setupProviderControls = (prefix) => {
            const mountEl = document.getElementById(`${prefix}-ai-provider-mount`);
            if (!mountEl || !window.MantisAIProviderUI) return;
            const ctrl = window.MantisAIProviderUI.createController({
                profile: 'binary_lab',
                prefix,
                showSaveButton: false,
                showInheritToggle: true,
                showAdvancedLimits: true,
                onChange: (updated) => {
                    state.settings = updated;
                },
            });
            state.aiControllers[prefix] = ctrl;
            document.getElementById(`${prefix}-ai-provider`)?.addEventListener('change', () => window.MantisAIGate?.apply());
            ctrl.mount(mountEl, state.settings);
        };

        setupProviderControls('bl-run');

        setupProviderControls('bl-set');



        document.getElementById('bl-settings')?.addEventListener('submit', saveEngineSettings);
        document.getElementById('bl-open-tools')?.addEventListener('click', () => window.openSettingsSection?.('analysis-tools'));

        document.getElementById('bl-refresh')?.addEventListener('click', () => refreshJobs(true));



                // Job Detail Tabs switching

        document.querySelectorAll('[data-bl-job-tab]').forEach(btn => btn.addEventListener('click', () => {

            state.jobTab = btn.dataset.blJobTab;

            render();

            if (state.selectedJob) {

                if (['functions', 'variables'].includes(state.jobTab) && !state.catalogs[slot(state.selectedJob)]) {

                    loadCatalogs(state.selectedJob);

                } else if (state.jobTab === 'ida-log') {

                    loadIdaLog(state.selectedJob);

                } else if (state.jobTab === 'analysis' && state.analysisMode === 'md') {

                    loadMarkdownReport();

                }

            }

        }));



        // Analysis toolbar controls

        document.getElementById('bl-switch-html')?.addEventListener('click', () => {

            state.analysisMode = 'html';

            render();

        });

        document.getElementById('bl-switch-md')?.addEventListener('click', () => {

            state.analysisMode = 'md';

            render();

            loadMarkdownReport();

        });



        // "View AI Analysis" buttons from Sample Queue

        document.querySelectorAll('div.bl-qc-quick-tab').forEach(tile => tile.addEventListener('keydown', event => {
            if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); tile.click(); }
        }));

        document.querySelectorAll('.bl-qc-quick-tab').forEach(btn => btn.addEventListener('click', () => {

            const tab = btn.dataset.tab;
            state.activeSampleIndex = Number(btn.dataset.sampleIdx || 0);

            if (tab) {

                state.jobTab = tab;

                render();

            }

        }));



        document.querySelectorAll('.bl-view-analysis-btn').forEach(btn => btn.addEventListener('click', () => {

            state.activeSampleIndex = Number(btn.dataset.sampleIdx || 0);

            state.jobTab = 'analysis';

            render();

            if (state.analysisMode === 'md') {

                loadMarkdownReport();

            }

        }));



        // Functions filters

        document.getElementById('bl-fn-search')?.addEventListener('input', (e) => {

            state.fnFilter = e.target.value;

            render();

            const inp = document.getElementById('bl-fn-search');

            if (inp) { inp.focus(); inp.setSelectionRange(inp.value.length, inp.value.length); }

        });

        document.getElementById('bl-fn-score-filter')?.addEventListener('change', (e) => {

            state.fnScoreFilter = e.target.value;

            render();

        });



        // Variables filters

        document.getElementById('bl-var-search')?.addEventListener('input', (e) => {

            state.varFilter = e.target.value;

            render();

            const inp = document.getElementById('bl-var-search');

            if (inp) { inp.focus(); inp.setSelectionRange(inp.value.length, inp.value.length); }

        });

        document.getElementById('bl-var-kind-filter')?.addEventListener('change', (e) => {

            state.varKindFilter = e.target.value;

            render();

        });



        // IDA Log tools

        document.getElementById('bl-ida-filter')?.addEventListener('input', (e) => {

            state.idaLogFilter = e.target.value;

            render();

            const inp = document.getElementById('bl-ida-filter');

            if (inp) { inp.focus(); inp.setSelectionRange(inp.value.length, inp.value.length); }

        });

        document.getElementById('bl-ida-filter-noise')?.addEventListener('change', (e) => {

            state.idaFilterNoise = !!e.target.checked;

            render();

        });



        document.getElementById('bl-ida-autoscroll')?.addEventListener('change', (e) => {

            state.idaAutoScroll = !!e.target.checked;

        });

        document.getElementById('bl-ida-refresh')?.addEventListener('click', () => {

            if (state.selectedJob) loadIdaLog(state.selectedJob);

        });

        document.getElementById('bl-ida-copy')?.addEventListener('click', () => {

            const logData = state.idaLogs[slot(state.selectedJob)];

            if (logData && logData.content) {

                navigator.clipboard.writeText(logData.content);

                showNotification('IDA log copied to clipboard.');

            }

        });



        document.querySelectorAll('[data-job-id]').forEach(card => card.addEventListener('click', async () => {

            const jid = card.dataset.jobId;

            if (state.selectedJob !== jid) {

                state.selectedJob = jid;
                state.activeSampleIndex = 0;

                state.showArtifacts = false;

            }

            render();

            try {

                const fullJob = await request(`/api/binary-lab/jobs/${encodeURIComponent(jid)}`);

                const index = state.jobs.findIndex(job => job.job_id === jid);

                if (index >= 0) state.jobs[index] = fullJob;

                render();

            } catch (e) {}

        }));



        document.getElementById('bl-cancel')?.addEventListener('click', async () => {

            const btn = document.getElementById('bl-cancel');

            if (btn) btn.disabled = true;

            try {

                await request(`/api/binary-lab/jobs/${encodeURIComponent(state.selectedJob)}/cancel`, { method: 'POST' });

                await refreshJobs();

            } catch (e) {

                showNotification(e.message);

                if (btn) btn.disabled = false;

            }

        });



        document.getElementById('bl-resume')?.addEventListener('click', async () => {

            const btn = document.getElementById('bl-resume');

            if (btn) btn.disabled = true;

            try {

                await request(`/api/binary-lab/jobs/${encodeURIComponent(state.selectedJob)}/resume`, { method: 'POST' });

                await refreshJobs();

            } catch (e) {

                showNotification(e.message);

                if (btn) btn.disabled = false;

            }

        });



        document.getElementById('bl-delete')?.addEventListener('click', async () => {

            const targetJobId = state.selectedJob;

            if (!targetJobId) return;

            const confirmed = await window.mantisConfirm({
                title: 'Delete Analysis Job',
                message: 'Delete this Binary Lab job and all generated artifacts?',
                details: `Job ID: ${targetJobId}`,
                confirmText: 'Delete Job',
                danger: true,
                icon: 'delete'
            });
            if (!confirmed) return;

            const btn = document.getElementById('bl-delete');

            if (btn) {

                btn.disabled = true;

                btn.innerHTML = '<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Deleting...';

            }

            try {

                // Optimistically remove from state and re-render immediately so the job vanishes right away

                state.jobs = (state.jobs || []).filter(job => job.job_id !== targetJobId);

                state.selectedJob = state.jobs.length > 0 ? state.jobs[0].job_id : '';

                state.showArtifacts = false;

                state._explicitEmptyConfirmed = true;

                render();



                // Delete on server

                await request(`/api/binary-lab/jobs/${encodeURIComponent(targetJobId)}`, { method: 'DELETE' });



                // Synchronize with server

                await refreshJobs(true);

                showNotification('Job deleted successfully.');

            } catch (e) {

                showNotification(e.message || 'Failed to delete job.');

                await refreshJobs(true);

            }

        });



        document.getElementById('bl-artifacts')?.addEventListener('click', async () => {

            state.showArtifacts = !state.showArtifacts;

            const target = document.getElementById('bl-artifact-list');

            const btn = document.getElementById('bl-artifacts');

            if (!state.showArtifacts) {

                if (target) target.innerHTML = '';

                if (btn) btn.innerHTML = '<span class="material-symbols-outlined" aria-hidden="true">folder_open</span> All Files';

                btn?.classList.remove('active');

            } else {

                if (btn) {

                    btn.innerHTML = '<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Loading...';

                    btn.classList.add('active');

                }

                await loadArtifacts();

                if (btn) btn.innerHTML = '<span class="material-symbols-outlined" aria-hidden="true">folder_off</span> Hide Files';

            }

        });



        document.querySelectorAll('[data-investigation-index]').forEach(button => button.addEventListener('click', () => window.addAnalysisToCase(state.selectedJob, Number(button.dataset.investigationIndex))));

        document.querySelectorAll('[data-triage-index]').forEach(button => button.addEventListener('click', () => {
            const index = Number(button.dataset.triageIndex);
            const job = state.jobs.find(item => item.job_id === state.selectedJob);
            window.StaticTriage.open(`/api/binary-lab/jobs/${encodeURIComponent(state.selectedJob)}/triage?sample_index=${index}`, job?.samples?.[index]?.name || 'Sample');
        }));

        document.getElementById('bl-sample-picker')?.addEventListener('change', event => {
            state.activeSampleIndex = Number(event.target.value);
            render();
            if (state.jobTab === 'analysis' && state.analysisMode === 'md') loadMarkdownReport();
        });

        document.querySelectorAll('[data-case-index]').forEach(button => button.addEventListener('click', async () => {

            const origHtml = button.innerHTML;

            button.disabled = true;

            button.innerHTML = '<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Starting...';

            try {

                const sampleIndex = Number(button.dataset.caseIndex);
                const jobId = state.selectedJob;
                const preview = await request(`/api/binary-lab/jobs/${encodeURIComponent(jobId)}/case/preview?sample_index=${sampleIndex}`);
                window.CaseTools.addToCase({
                    title: 'Add Binary Lab evidence to Case Manager',
                    open: 'evidence',
                    notice: 'Selected evidence and a sample reference are shared with the case. Candidate network strings remain unverified.',
                    items: preview.observations.slice(0, 50).map((item, index) => ({
                        part: 'selected', label: `${item.type}: ${item.value}`, detail: item.statement,
                        data: index, checked: item.confidence === 'observed',
                    })),
                    extra: { analysis: { job_id: jobId, sample_index: sampleIndex } },
                    send: ({ selected, analysis, ...body }) => window.CaseTools.api('/add', 'POST', {
                        ...body, analysis: { ...analysis, evidence_indexes: selected || [] },
                    }),
                });

            } catch (error) { 

                showNotification(error.message, 'error'); 

            } finally {

                button.disabled = false;

                button.innerHTML = origHtml;

            }

        }));
    }



    async function load() {

        shell();

        try {

            [state.status, state.settings] = await Promise.all([request('/api/binary-lab/status'), request('/api/binary-lab/settings')]);

            const jobs = await request('/api/binary-lab/jobs?limit=100');

            state.jobs = jobs.jobs || [];

            if (state.jobs.length > 0 && !state.selectedJob) {

                state.selectedJob = state.jobs[0].job_id;

                try {

                    const full = await request(`/api/binary-lab/jobs/${encodeURIComponent(state.selectedJob)}`);

                    state.jobs[0] = full;

                } catch (e) {}

            }

            state.loaded = true;

            render();

        } catch (error) {

            document.getElementById('bl-content').innerHTML = `<div class="bl-error"><span class="material-symbols-outlined" aria-hidden="true">warning</span>${esc(error.message)}</div>`;

        }

    }



    /** Links the analysis of one sample to a case, together with the indicators that the analyst ticks. */
    window.addAnalysisToCase = async (jobId, index) => {
        const T = window.CaseTools;
        try {
            const d = await T.api(`/analysis/${encodeURIComponent(jobId)}/${index}`);
            const list = d.indicators || [];
            T.addToCase({ open: 'samples', extra: { analysis: { job_id: jobId, sample_index: index } },
                summary: `<p><strong>${esc(d.name || 'Sample')}</strong> <span class="hd-mono cm-break">${esc(d.sha256 || '')}</span></p>`,
                notice: `The case gets a reference to this analysis. The analysis stays in Binary Lab.${list.length ? ` Indicators found by the analysis are not verified.${d.indicator_total > list.length ? ` The first ${list.length} of ${d.indicator_total} are listed.` : ''}` : ''}`,
                items: list.map(i => ({ ...T.iocItem(i.value, T.TYPES[i.type] || i.type || '', { type: i.type || 'auto', description: `Found by static analysis of ${d.sha256}` }), checked: false })) });
        } catch (error) { showNotification(error.message, 'error'); }
    };

    /** Opens the page on one job, for example from a case. */
    window.openBinaryLabJob = async (jobId, sampleIndex) => {
        if (!state.jobs.some(job => job.job_id === jobId)) {
            try { state.jobs.unshift(await request(`/api/binary-lab/jobs/${encodeURIComponent(jobId)}`)); } catch (error) { showNotification(error.message, 'error'); return; }
        }
        if (Number.isInteger(sampleIndex)) state.activeSampleIndex = sampleIndex;
        else if (state.selectedJob !== jobId) state.activeSampleIndex = 0;
        state.selectedJob = jobId;
        window.openBinaryLab('jobs');
    };

    /** Another person signed in: drop what the last one loaded. */
    document.addEventListener('mantis:user-changed', () => {
        Object.assign(state, { loaded: false, jobs: [], selectedJob: '', activeSampleIndex: 0, catalogs: {}, idaLogs: {}, analysisMarkdownCache: {}, showArtifacts: false });
        const pane = document.getElementById('binary-lab-pane');
        if (pane && pane.style.display !== 'none' && document.getElementById('bl-content')) load();
    });

    window.openBinaryLab = function (view) {

        state.view = view || 'new';

        state.showArtifacts = false;

        if (!state.loaded) {

            load();

        } else {

            // Refresh latest MANTIS AI + Binary Lab settings so inherited summary stays current
            request('/api/binary-lab/settings').then(fresh => {
                state.settings = fresh;
                render();
            }).catch(() => render());

            refreshJobs();

        }

        clearInterval(state.poller);

        state.poller = setInterval(() => {

            const pane = document.getElementById('binary-lab-pane');

            if (pane?.style.display !== 'none' && state.jobs.some(job => ['queued', 'running', 'cancelling'].includes(job.status) || (job.samples || []).some(sample => Object.values(sample.sandbox || {}).some(item => ['queued', 'running'].includes(item.status))))) refreshJobs().catch(() => {});

        }, 2500);

    };

    window.BinaryLab = {
        openJob(jobId) {
            state.view = 'jobs';
            state.selectedJob = jobId;
            state.jobTab = 'reports';
            state.showArtifacts = false;
            if (!state.loaded) load();
            else { render(); refreshJobs(); }
        },
    };

})();


/**
 * MANTIS API Keys & Integrations — Metadata-Driven UI Component
 *
 * Replaces 800+ lines of repetitive static HTML in index.html with a clean,
 * centralized provider registry rendered synchronously before app.js initializes
 * so all existing input IDs, storage bindings, NetAPI tests, MISP/MWDB controls,
 * and Team Server banners continue to work seamlessly.
 */
(function () {
    'use strict';

    const BUILTIN_SOURCES = [
        { name: 'Internet Archive', icon: 'fa-landmark', caps: 'URL · Domain' },
        { name: 'ORKL CTI', icon: 'fa-book-skull', caps: 'Threat Reports · Keyword' },
        { name: 'RansomLook.io', icon: 'fa-skull', caps: 'Ransomware' },
        { name: 'Ransomware.live', icon: 'fa-biohazard', caps: 'Ransomware' },
        { name: 'MISP Galaxy', icon: 'fa-atom', caps: 'Actors · Malware' },
        { name: 'ThreatMiner', icon: 'fa-magnifying-glass', caps: 'IP · Domain · Hash' },
        { name: 'OpenPhish', icon: 'fa-fish-fins', caps: 'Phishing URLs' },
        { name: 'Common Crawl', icon: 'fa-box-archive', caps: 'Domain · URL' },
        { name: 'SANS ISC', icon: 'fa-shield-halved', caps: 'IP Reputation' },
        { name: 'Malware.News', icon: 'fa-newspaper', caps: 'CTI Articles' },
        { name: 'Local RSS', icon: 'fa-rss', caps: 'CTI Feeds' },
        { name: 'CTI Articles', icon: 'fa-file-lines', caps: 'CTI Collection' },
        { name: 'RIPEstat', icon: 'fa-network-wired', caps: 'IP · ASN · BGP' },
        { name: 'crt.sh', icon: 'fa-certificate', caps: 'Certificates · Domain' },
        { name: 'Local YARA Rules', icon: 'fa-code', caps: 'Rule Matching' },
    ];

    const STANDARD_PROVIDERS = [
        { id: 'abuseipdb', inputId: 'abuseipdb-key', name: 'AbuseIPDB', icon: 'fa-shield-virus', types: ['ip'], placeholder: 'Enter AbuseIPDB API Key', docUrl: 'https://www.abuseipdb.com/api', docLabel: 'Get Key' },
        { id: 'threatcluster', inputId: 'threatcluster-key', name: 'ThreatCluster', icon: 'fa-diagram-project', types: ['ip', 'domain', 'hash', 'email'], placeholder: 'Enter ThreatCluster API Key (tc_live_...)', docUrl: 'https://threatcluster.io/api', docLabel: 'Get Key' },
        {
            id: 'netapi', inputId: 'netapi-key', name: 'NetAPI', optionalLabel: 'Optional Token', icon: 'fa-satellite',
            types: ['ip', 'domain', 'url', 'keyword', 'infra'],
            placeholder: 'Optional NetAPI Bearer Token (lookup-domain & lookup-ip)',
            docUrl: 'https://netapi.com/help/api/', docLabel: 'API Docs',
            helpText: 'Free without token: Nightwatch honeypot IPs, compromised domains, reputation checks, and newly registered domains. Optional token enables domain enrichment & reverse IP (free tier: 50 lookups/day).',
            hasTestButton: true,
        },
        { id: 'abuse.ch threatfox', inputId: 'abusech-key', name: 'abuse.ch', subtitle: 'ThreatFox · MalwareBazaar · YARAify', icon: 'fa-biohazard', types: ['ip', 'domain', 'hash', 'url', 'keyword'], placeholder: 'Enter abuse.ch Auth-Key', docUrl: 'https://threatfox.abuse.ch/api/#auth_key', docLabel: 'Get Key' },
        { id: 'alienvault otx', inputId: 'otx-key', name: 'AlienVault OTX', icon: 'fa-satellite-dish', types: ['ip', 'domain', 'hash', 'keyword'], placeholder: 'Enter OTX API Key', docUrl: 'https://otx.alienvault.com/api', docLabel: 'Get Key' },
        { id: 'censys search', inputId: 'censys-key', name: 'Censys Search', icon: 'fa-globe', types: ['ip', 'infra'], placeholder: 'Enter Censys Personal Access Token', docUrl: 'https://docs.censys.com/reference/get-started', docLabel: 'Get Key' },
        { id: 'netlas.io', inputId: 'netlas-key', name: 'Netlas.io', icon: 'fa-network-wired', types: ['domain', 'ip', 'infra'], placeholder: 'Enter Netlas API Key', docUrl: 'https://app.netlas.io/profile/', docLabel: 'Get Key' },
        { id: 'zoomeye', inputId: 'zoomeye-key', name: 'ZoomEye', icon: 'fa-eye', types: ['domain', 'ip', 'infra'], placeholder: 'Enter ZoomEye API Key', docUrl: 'https://www.zoomeye.ai/', docLabel: 'Get Key' },
        { id: 'cyberbriefing', inputId: 'cb-key', name: 'CyberBriefing', icon: 'fa-file-shield', types: ['hash', 'keyword'], placeholder: 'Enter CyberBriefing API Key', docUrl: 'https://www.cyberbriefing.info/docs', docLabel: 'Get Key' },
        { id: 'dnsdumpster', inputId: 'dnsdumpster-key', name: 'DNSDumpster', icon: 'fa-sitemap', types: ['domain', 'infra'], placeholder: 'Enter DNSDumpster API Key', docUrl: 'https://dnsdumpster.com/developer/', docLabel: 'Get Key' },
        { id: 'driftnet', inputId: 'driftnet-key', name: 'Driftnet', icon: 'fa-tower-broadcast', types: ['ip', 'domain', 'infra'], placeholder: 'Enter Driftnet API Token', docUrl: 'https://driftnet.io/api-docs/getting-started', docLabel: 'Get Key' },
        { id: 'etugen', inputId: 'etugen-key', name: 'Etugen', icon: 'fa-crosshairs', types: ['ip', 'domain', 'keyword'], placeholder: 'Enter Etugen API Key', docUrl: 'https://app.etugen.io/', docLabel: 'Get Key' },
        { id: 'fofa pro', inputId: 'fofa-key', name: 'FOFA Pro', icon: 'fa-magnifying-glass-location', types: ['ip', 'domain', 'hash', 'keyword'], placeholder: 'Enter FOFA API Key', docUrl: 'https://fofa.info/', docLabel: 'Get Key' },
        { id: 'github token', inputId: 'github-key', name: 'GitHub Token', icon: 'fa-brands fa-github', types: ['keyword'], placeholder: 'Enter GitHub Personal Access Token', docUrl: 'https://docs.github.com/en/rest/authentication/authenticating-to-the-rest-api?apiVersion=2026-03-10', docLabel: 'Get Key' },
        { id: 'hatching triage', inputId: 'triage-key', name: 'Hatching Triage', icon: 'fa-vial-virus', types: ['keyword', 'hash'], placeholder: 'Enter Hatching Triage API Key', docUrl: 'https://tria.ge/dashboard/api', docLabel: 'Get Key' },
        { id: 'hybrid analysis', inputId: 'ha-key', name: 'Hybrid Analysis', icon: 'fa-flask-vial', types: ['hash'], placeholder: 'Enter Hybrid Analysis API Key', docUrl: 'https://hybrid-analysis.com/', docLabel: 'Get Key' },
        { id: 'malshare', inputId: 'malshare-key', name: 'MalShare', icon: 'fa-bug', types: ['hash', 'keyword'], placeholder: 'Enter MalShare API Key', docUrl: 'https://malshare.com/', docLabel: 'Get Key' },
        { id: 'kaspersky tip', inputId: 'tip-key', name: 'Kaspersky TIP', icon: 'fa-shield-halved', types: ['keyword', 'hash'], placeholder: 'Enter Kaspersky TIP API Key', docUrl: 'https://tip.kaspersky.com/account', docLabel: 'Get Key' },
        { id: 'pulsedive', inputId: 'pulsedive-key', name: 'Pulsedive', icon: 'fa-wave-square', types: ['ip', 'domain', 'url', 'keyword', 'infra'], placeholder: 'Enter Pulsedive API Key', docUrl: 'https://pulsedive.com/', docLabel: 'Get Key' },
        { id: 'scanmalware', inputId: 'scanmalware-key', name: 'ScanMalware', icon: 'fa-microscope', types: ['domain', 'url', 'hash', 'infra'], placeholder: 'Enter ScanMalware API Key', docUrl: 'https://scanmalware.com/account', docLabel: 'Get Key' },
        { id: 'ransomware.live pro', inputId: 'rwlive-key', name: 'Ransomware.live PRO', icon: 'fa-skull-crossbones', types: ['keyword'], placeholder: 'Enter Ransomware.live PRO API Key', docUrl: 'https://api-pro.ransomware.live/docs', docLabel: 'Get Key' },
        { id: 'shodan', inputId: 'shodan-key', name: 'Shodan', icon: 'fa-server', types: ['ip', 'infra'], placeholder: 'Enter Shodan API Key', docUrl: 'https://developer.shodan.io/api', docLabel: 'Get Key' },
        { id: 'silent push', inputId: 'silentpush-key', name: 'Silent Push', icon: 'fa-bullseye', types: ['ip', 'domain', 'infra'], placeholder: 'Enter Silent Push API Key', docUrl: 'https://help.silentpush.com/docs/get-started-with-api', docLabel: 'Get Key' },
        { id: 'greynoise', inputId: 'greynoise-key', name: 'GreyNoise', icon: 'fa-filter', types: ['ip', 'infra'], placeholder: 'Enter GreyNoise API Key', docUrl: 'https://docs.greynoise.io/', docLabel: 'Get Key' },
        { id: 'leakix', inputId: 'leakix-key', name: 'LeakIX', icon: 'fa-droplet', types: ['ip', 'domain', 'infra'], placeholder: 'Enter LeakIX API Key', docUrl: 'https://leakix.net/documentation', docLabel: 'Get Key' },
        { id: 'phishstats', inputId: 'phishstats-key', name: 'PhishStats', icon: 'fa-fish-fins', types: ['url', 'domain'], placeholder: 'Enter PhishStats API Key', docUrl: 'https://phishstats.info/', docLabel: 'Get Key' },
        { id: 'threatbook', inputId: 'threatbook-key', name: 'ThreatBook', icon: 'fa-book-open', types: ['ip', 'domain', 'hash'], placeholder: 'Enter ThreatBook API Key', docUrl: 'https://x.threatbook.com/', docLabel: 'Get Key' },
        { id: 'urlscan.io', inputId: 'urlscan-key', name: 'URLScan.io', icon: 'fa-magnifying-glass', types: ['ip', 'domain', 'url', 'hash'], placeholder: 'Enter URLScan.io API Key', docUrl: 'https://urlscan.io/', docLabel: 'Get Key' },
        { id: 'validin', inputId: 'validin-key', name: 'Validin', icon: 'fa-layer-group', types: ['ip', 'domain', 'hash', 'keyword', 'infra'], placeholder: 'Enter Validin API Key', docUrl: 'https://app.validin.com/', docLabel: 'Get Key' },
        { id: 'virustotal', inputId: 'vt-key', name: 'VirusTotal', icon: 'fa-virus-slash', types: ['ip', 'domain', 'hash', 'url'], placeholder: 'Enter VirusTotal API Key', docUrl: 'https://www.virustotal.com/gui/user/username/apikey', docLabel: 'Get Key' },
        { id: 'leak-lookup', inputId: 'leaklookup-key', name: 'Leak-Lookup', icon: 'fa-user-secret', types: ['domain', 'keyword'], placeholder: 'Enter Leak-Lookup API Key', docUrl: 'https://leak-lookup.com/docs/search', docLabel: 'Get Key' },
        {
            id: 'x / twitter', name: 'X / Twitter', icon: 'fa-brands fa-x-twitter',
            types: ['keyword', 'x-monitor'],
            docUrl: 'https://twitterapi.io/', docLabel: 'Get Key',
            kind: 'x_twitter',
        },
    ];

    const CAP_LABELS = {
        hash: 'Hash',
        domain: 'Domain',
        ip: 'IP',
        url: 'URL',
        infra: 'Infra',
        keyword: 'Keyword',
        email: 'Email',
        'x-monitor': 'X Monitor',
    };

    function esc(v) {
        return String(v == null ? '' : v)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function iconClass(ic) {
        if (!ic) return 'fa-solid fa-key';
        return ic.includes('fa-brands') || ic.includes('fa-regular') || ic.includes('fa-solid') ? ic : `fa-solid ${ic}`;
    }

    function renderCapBadges(types) {
        return `<div class="ak-caps">${types.map((t) => `<span class="ak-cap-tag">${esc(CAP_LABELS[t] || t.toUpperCase())}</span>`).join('')}</div>`;
    }

    function renderStandardProvider(p) {
        if (p.kind === 'x_twitter') {
            return `
                <div class="form-group api-key-card ak-row ak-row-wide" data-provider="${esc(p.id)}" data-types="${esc(p.types.join(' '))}" data-saved="false">
                    <div class="ak-row-head">
                        <div class="ak-row-title">
                            <span class="api-card-status-dot" title="Not configured"></span>
                            <i class="${iconClass(p.icon)} ak-prov-icon" aria-hidden="true"></i>
                            <label class="ak-prov-name">X / Twitter</label>
                            <span class="ak-state-pill" data-state-pill>Unconfigured</span>
                        </div>
                        <div class="ak-row-head-right">
                            ${renderCapBadges(p.types)}
                            <a href="${esc(p.docUrl)}" target="_blank" rel="noopener noreferrer" class="ak-doc-link" title="Get a Twitter / X API key">
                                <span>Get API key</span>
                                <i class="fa-solid fa-arrow-up-right-from-square" aria-hidden="true"></i>
                            </a>
                        </div>
                    </div>

                    <div class="ak-x-auth-block">
                        <div class="ak-label-between">
                            <span class="ak-sub-label">Authentication method</span>
                            <button type="button" class="x-source-clear" id="x-source-clear" hidden>Disable X source</button>
                        </div>
                        <div class="ak-segmented x-source-choice" role="radiogroup" aria-label="X / Twitter authentication method">
                            <label class="ak-seg-option x-source-option">
                                <input type="radio" name="x-collector-provider" value="twitterapi">
                                <span>TwitterAPI.io</span>
                            </label>
                            <label class="ak-seg-option x-source-option">
                                <input type="radio" name="x-collector-provider" value="x_official">
                                <span>Official X API v2</span>
                            </label>
                        </div>
                    </div>

                    <div class="ak-x-fields">
                        <div class="x-source-field ak-sub-field" data-x-source="twitterapi">
                            <label for="twitter-key">TwitterAPI.io API key</label>
                            <div class="api-input-wrapper ak-input-wrap">
                                <input type="password" id="twitter-key" class="ak-input" placeholder="Enter TwitterAPI.io API key" autocomplete="new-password" spellcheck="false">
                                <button type="button" class="btn-toggle-key-mask ak-eye-btn" title="Show key" aria-label="Toggle TwitterAPI.io API key visibility" aria-pressed="false">
                                    <i class="fa-solid fa-eye" aria-hidden="true"></i>
                                </button>
                            </div>
                            <div class="ak-field-helper">Requires a TwitterAPI.io API subscription.</div>
                        </div>
                        <div class="x-source-field ak-sub-field" data-x-source="x_official" hidden>
                            <label for="x-official-key">Official X API v2 bearer token</label>
                            <div class="api-input-wrapper ak-input-wrap">
                                <input type="password" id="x-official-key" class="ak-input" placeholder="Enter Official X API v2 bearer token" autocomplete="new-password" spellcheck="false">
                                <button type="button" class="btn-toggle-key-mask ak-eye-btn" title="Show key" aria-label="Toggle Official X API v2 bearer token visibility" aria-pressed="false">
                                    <i class="fa-solid fa-eye" aria-hidden="true"></i>
                                </button>
                            </div>
                            <div class="ak-field-helper">Requires an X Developer account with API v2 bearer token access.</div>
                        </div>
                    </div>
                </div>
            `;
        }

        const helpHtml = p.helpText
            ? `<details class="ak-inline-help">
                <summary><i class="fa-solid fa-circle-info" aria-hidden="true"></i> Free tier &amp; token details</summary>
                <p>${esc(p.helpText)}</p>
               </details>`
            : '';

        const inputArea = p.hasTestButton
            ? `<div class="ak-input-action-row">
                <div class="api-input-wrapper ak-input-wrap">
                    <input type="password" id="${esc(p.inputId)}" class="ak-input" placeholder="${esc(p.placeholder)}" autocomplete="new-password" spellcheck="false">
                    <button type="button" class="btn-toggle-key-mask ak-eye-btn" title="Show key" aria-label="Toggle ${esc(p.name)} key visibility" aria-pressed="false">
                        <i class="fa-solid fa-eye" aria-hidden="true"></i>
                    </button>
                </div>
                <button type="button" id="btn-test-netapi" class="ai-btn ai-btn-secondary ak-test-btn" title="Test NetAPI connection and inspect account tier/limits">
                    <i class="fa-solid fa-plug-circle-check" aria-hidden="true"></i> Test
                </button>
               </div>
               <div id="netapi-status-badge" class="ak-conn-status"></div>`
            : `<div class="api-input-wrapper ak-input-wrap">
                <input type="password" id="${esc(p.inputId)}" class="ak-input" placeholder="${esc(p.placeholder)}" autocomplete="new-password" spellcheck="false">
                <button type="button" class="btn-toggle-key-mask ak-eye-btn" title="Show key" aria-label="Toggle ${esc(p.name)} key visibility" aria-pressed="false">
                    <i class="fa-solid fa-eye" aria-hidden="true"></i>
                </button>
               </div>`;

        return `
            <div class="form-group api-key-card ak-row" data-provider="${esc(p.id)}" data-types="${esc(p.types.join(' '))}" data-saved="false">
                <div class="ak-row-head">
                    <div class="ak-row-title">
                        <span class="api-card-status-dot" title="Not configured"></span>
                        <i class="${iconClass(p.icon)} ak-prov-icon" aria-hidden="true"></i>
                        <label for="${esc(p.inputId)}" class="ak-prov-name">
                            ${esc(p.name)}
                            ${p.optionalLabel ? `<span class="ak-optional-tag">(${esc(p.optionalLabel)})</span>` : ''}
                        </label>
                        <span class="ak-state-pill" data-state-pill>Unconfigured</span>
                    </div>
                    <div class="ak-row-head-right">
                        <a href="${esc(p.docUrl)}" target="_blank" rel="noopener noreferrer" class="ak-doc-link" title="${esc(p.docLabel)} — ${esc(p.name)}">
                            <span>${esc(p.docLabel)}</span>
                            <i class="fa-solid fa-arrow-up-right-from-square" aria-hidden="true"></i>
                        </a>
                    </div>
                </div>
                ${p.subtitle ? `<div class="ak-prov-sub">${esc(p.subtitle)}</div>` : ''}
                ${inputArea}
                <div class="ak-row-foot">
                    ${renderCapBadges(p.types)}
                    ${helpHtml}
                </div>
            </div>
        `;
    }

    function renderSelfHostedSection() {
        return `
            <div class="ak-section-block" id="ak-enterprise-section">
                <div class="ak-section-heading">
                    <span class="ak-section-title">Self-Hosted &amp; Enterprise Integrations</span>
                    <span class="ak-section-desc">Private instances requiring custom URLs, TLS options, or dedicated credentials.</span>
                </div>

                <div class="ak-enterprise-grid">
                    <div class="form-group api-key-card ak-row ak-row-wide" data-provider="misp" data-types="ip domain url hash" data-saved="false">
                        <div class="ak-row-head">
                            <div class="ak-row-title">
                                <span class="api-card-status-dot" title="Not configured"></span>
                                <i class="fa-solid fa-server ak-prov-icon" aria-hidden="true"></i>
                                <label for="misp-url" class="ak-prov-name">MISP Instance</label>
                                <span class="ak-state-pill" data-state-pill>Unconfigured</span>
                            </div>
                            <div class="ak-row-head-right">
                                ${renderCapBadges(['ip', 'domain', 'url', 'hash'])}
                                <a href="https://www.misp-project.org/" target="_blank" rel="noopener noreferrer" class="ak-doc-link" title="MISP Project Documentation">
                                    <span>MISP Docs</span>
                                    <i class="fa-solid fa-arrow-up-right-from-square" aria-hidden="true"></i>
                                </a>
                            </div>
                        </div>
                        <div class="ak-misp-fields">
                            <div class="ak-sub-field">
                                <label for="misp-url">Instance URL</label>
                                <input type="text" id="misp-url" class="ak-input" placeholder="https://misp.example.org" autocomplete="off" spellcheck="false">
                            </div>
                            <div class="ak-sub-field">
                                <label for="misp-key">Automation / Auth Key</label>
                                <div class="api-input-wrapper ak-input-wrap">
                                    <input type="password" id="misp-key" class="ak-input" placeholder="Enter auth key" autocomplete="new-password" spellcheck="false">
                                    <button type="button" class="btn-toggle-key-mask ak-eye-btn" title="Show key" aria-label="Toggle MISP Auth Key visibility" aria-pressed="false">
                                        <i class="fa-solid fa-eye" aria-hidden="true"></i>
                                    </button>
                                </div>
                            </div>
                        </div>
                        <div class="ak-ssl-block">
                            <label class="ak-ssl-toggle" for="misp-verify-ssl">
                                <input type="checkbox" id="misp-verify-ssl" checked>
                                <span class="ak-ssl-copy">
                                    <strong>Verify TLS/SSL certificate</strong>
                                    <small>Disable only for trusted internal instances using self-signed certificates.</small>
                                </span>
                            </label>
                            <div class="ak-ssl-warning" id="misp-ssl-warning" hidden>
                                <i class="fa-solid fa-triangle-exclamation" aria-hidden="true"></i>
                                <span>TLS certificate verification is disabled. Connections to this MISP instance are vulnerable to man-in-the-middle interception.</span>
                            </div>
                        </div>
                    </div>

                    <div class="form-group api-key-card ak-row ak-row-wide" data-provider="mwdb" data-types="hash" data-saved="false" id="ak-mwdb-card">
                        <div class="ak-row-head">
                            <div class="ak-row-title">
                                <span class="api-card-status-dot" title="Not configured"></span>
                                <i class="fa-solid fa-database ak-prov-icon" aria-hidden="true"></i>
                                <label for="mwdb-url" class="ak-prov-name">MWDB</label>
                                <span class="ak-state-pill" data-state-pill>Unconfigured</span>
                            </div>
                            <div class="ak-row-head-right">
                                ${renderCapBadges(['hash'])}
                                <a href="https://mwdb.readthedocs.io/" target="_blank" rel="noopener noreferrer" class="ak-doc-link" title="MWDB Core Documentation">
                                    <span>MWDB Docs</span>
                                    <i class="fa-solid fa-arrow-up-right-from-square" aria-hidden="true"></i>
                                </a>
                            </div>
                        </div>
                        <div class="ak-prov-sub">Connect a self-hosted MWDB Core instance for malware sample lookup and case linking.</div>
                        <div class="ak-misp-fields">
                            <div class="ak-sub-field">
                                <label for="mwdb-url">Instance URL</label>
                                <input type="text" id="mwdb-url" class="ak-input" placeholder="https://mwdb.example.org" autocomplete="off" spellcheck="false">
                            </div>
                            <div class="ak-sub-field">
                                <label for="mwdb-key">API Key</label>
                                <div class="api-input-wrapper ak-input-wrap">
                                    <input type="password" id="mwdb-key" class="ak-input" placeholder="Enter MWDB API key" autocomplete="new-password" spellcheck="false">
                                    <button type="button" class="btn-toggle-key-mask ak-eye-btn" title="Show key" aria-label="Toggle MWDB API key visibility" aria-pressed="false">
                                        <i class="fa-solid fa-eye" aria-hidden="true"></i>
                                    </button>
                                </div>
                            </div>
                        </div>
                        <div class="ak-inline-error" id="mwdb-config-error" hidden></div>
                    </div>
                </div>
            </div>
        `;
    }

    function renderAll() {
        const section = document.getElementById('settings-section-api');
        if (!section) return;

        // Collect all unique capabilities across standard + MISP providers
        const allTypes = new Set();
        STANDARD_PROVIDERS.forEach((p) => p.types.forEach((t) => allTypes.add(t)));
        ['ip', 'domain', 'url', 'hash'].forEach((t) => allTypes.add(t));
        const orderedCaps = ['hash', 'domain', 'ip', 'url', 'infra', 'keyword', 'email', 'x-monitor'].filter((c) => allTypes.has(c));

        section.innerHTML = `
            <div class="ak-workbench" id="ak-workbench">
                <header class="ak-header">
                    <div class="ak-header-title">
                        <i class="fa-solid fa-key" aria-hidden="true"></i>
                        <div>
                            <h3>API Keys &amp; Integrations</h3>
                            <p>Manage threat-intelligence credentials, provider capabilities, and self-hosted enterprise connections.</p>
                        </div>
                    </div>
                    <div class="api-key-transfer-actions">
                        <button type="button" class="ai-btn ai-btn-ghost" id="btn-export-api-keys" title="Export configured keys as JSON">
                            <i class="fa-solid fa-file-export" aria-hidden="true"></i> Export
                        </button>
                        <button type="button" class="ai-btn ai-btn-ghost" id="btn-import-api-keys" title="Import keys from JSON backup">
                            <i class="fa-solid fa-file-import" aria-hidden="true"></i> Import
                        </button>
                        <input type="file" id="api-keys-import-file" accept=".json,application/json" hidden aria-label="Choose API keys backup JSON">
                    </div>
                </header>

                <!-- Compact Integration Overview -->
                <div class="ak-overview" aria-label="Integration Overview">
                    <div class="ak-ov-item">
                        <span class="ak-ov-label">Configurable Providers</span>
                        <span class="ak-ov-value" id="ak-ov-total">${STANDARD_PROVIDERS.length + 1}</span>
                    </div>
                    <div class="ak-ov-item">
                        <span class="ak-ov-label">Configured (Saved)</span>
                        <span class="ak-ov-value ak-val-configured" id="ak-ov-configured">0</span>
                    </div>
                    <div class="ak-ov-item">
                        <span class="ak-ov-label">Unconfigured</span>
                        <span class="ak-ov-value" id="ak-ov-unconfigured">${STANDARD_PROVIDERS.length + 1}</span>
                    </div>
                    <div class="ak-ov-item">
                        <span class="ak-ov-label">Built-in Keyless</span>
                        <span class="ak-ov-value">${BUILTIN_SOURCES.length} available</span>
                    </div>
                </div>

                <!-- Team Server / Auth Vault Banner (populated by auth.js) -->
                <div id="settings-user-key-banner"></div>

                <!-- Collapsible Built-in Threat Sources -->
                <details class="ak-builtin-details" id="ak-builtin-details">
                    <summary>
                        <span class="ak-builtin-title">
                            <i class="fa-solid fa-layer-group" aria-hidden="true"></i>
                            Built-in Threat Sources
                            <span class="ak-builtin-count">${BUILTIN_SOURCES.length} keyless sources available</span>
                        </span>
                        <span class="ak-builtin-hint">No API key required · Click to inspect</span>
                    </summary>
                    <div class="ak-builtin-grid">
                        ${BUILTIN_SOURCES.map((s) => `
                            <div class="ak-builtin-item">
                                <i class="fa-solid ${esc(s.icon)}" aria-hidden="true"></i>
                                <div>
                                    <strong>${esc(s.name)}</strong>
                                    <span>${esc(s.caps)}</span>
                                </div>
                            </div>
                        `).join('')}
                    </div>
                </details>

                <!-- Unified Search & Filter Toolbar -->
                <div class="ak-toolbar">
                    <div class="ak-toolbar-top">
                        <div class="api-search-wrapper ak-search-wrap">
                            <i class="fa-solid fa-magnifying-glass api-search-icon" aria-hidden="true"></i>
                            <input type="text" id="api-keys-search-input" class="ak-search-input" placeholder="Search providers by name or capability (e.g. VirusTotal, Shodan, Email, IP)..." autocomplete="off" aria-label="Filter API key providers">
                            <button type="button" id="api-keys-search-clear" class="api-search-clear-btn" title="Clear search" aria-label="Clear search" style="display:none;">
                                <i class="fa-solid fa-xmark" aria-hidden="true"></i>
                            </button>
                        </div>
                        <div class="ak-status-filter" role="group" aria-label="Filter by configuration status">
                            <button type="button" class="ak-status-btn active" data-status-filter="all">All</button>
                            <button type="button" class="ak-status-btn" data-status-filter="configured">Configured <span class="ak-mini-count" id="api-count-configured">0</span></button>
                            <button type="button" class="ak-status-btn" data-status-filter="not-configured">Not Configured <span class="ak-mini-count" id="api-count-not-configured">0</span></button>
                            <button type="button" class="ak-status-btn" data-status-filter="unsaved">Unsaved <span class="ak-mini-count" id="api-count-unsaved">0</span></button>
                        </div>
                    </div>
                    <div class="ak-toolbar-bottom">
                        <div class="api-filter-pills ak-cap-pills" role="group" aria-label="Filter providers by capability">
                            <button type="button" class="api-filter-pill active" data-filter="all">All <span class="filter-count" id="api-count-all">${STANDARD_PROVIDERS.length + 1}</span></button>
                            ${orderedCaps.map((c) => `<button type="button" class="api-filter-pill" data-filter="${esc(c)}">${esc(CAP_LABELS[c] || c)} <span class="filter-count">0</span></button>`).join('')}
                        </div>
                        <div class="ak-result-meta">
                            <span id="ak-visible-count">Showing ${STANDARD_PROVIDERS.length + 1} of ${STANDARD_PROVIDERS.length + 1}</span>
                            <button type="button" id="ak-clear-filters" class="ai-inline-action-btn" style="display:none;">
                                <i class="fa-solid fa-filter-circle-xmark" aria-hidden="true"></i> Clear Filters
                            </button>
                        </div>
                    </div>
                </div>

                <!-- Standard API Key Providers -->
                <div class="ak-section-block" id="ak-standard-section">
                    <div class="ak-section-heading">
                        <span class="ak-section-title">API Key Providers</span>
                        <span class="ak-section-desc">Presence of a saved key marks a provider as configured, not verified.</span>
                    </div>
                    <div class="api-keys-grid ak-provider-grid" id="ak-standard-grid">
                        ${STANDARD_PROVIDERS.map(renderStandardProvider).join('')}
                    </div>
                </div>

                <!-- Self-Hosted & Enterprise Integrations -->
                ${renderSelfHostedSection()}

                <!-- Empty State -->
                <div class="ak-empty-state" id="api-keys-empty-state" style="display:none;">
                    <i class="fa-solid fa-magnifying-glass" aria-hidden="true"></i>
                    <strong>No providers match your current filters</strong>
                    <p>Try clearing the search query or switching to All capabilities and statuses.</p>
                    <button type="button" class="ai-btn ai-btn-secondary" id="ak-empty-reset-btn">
                        <i class="fa-solid fa-rotate-left" aria-hidden="true"></i> Reset Filters
                    </button>
                </div>

                <!-- Sticky Save & Configuration Action Bar -->
                <div class="api-save-bar ak-sticky-bar" id="ak-sticky-bar">
                    <div class="ak-sticky-left">
                        <span class="ai-state-chip neutral" id="ak-dirty-chip">
                            <i class="fa-regular fa-circle-check" aria-hidden="true"></i> All changes saved
                        </span>
                        <span class="ak-storage-note" id="ak-storage-note">
                            <i class="fa-solid fa-shield-halved" aria-hidden="true"></i>
                            <span id="ak-storage-text">Workstation mode: keys are stored locally in this browser.</span>
                        </span>
                    </div>
                    <div class="api-save-actions ak-sticky-actions">
                        <span id="api-save-feedback" class="api-save-feedback" style="display:none;">
                            <i class="fa-solid fa-circle-check" aria-hidden="true"></i> Saved
                        </span>
                        <button type="button" class="ai-btn ai-btn-ghost" id="btn-discard-api-keys" style="display:none;">
                            <i class="fa-solid fa-rotate-left" aria-hidden="true"></i> Discard Changes
                        </button>
                        <button type="button" class="ai-btn ai-btn-primary" id="btn-save-settings">
                            <i class="fa-solid fa-floppy-disk" aria-hidden="true"></i> Save Settings
                        </button>
                    </div>
                </div>
            </div>
        `;
    }

    // State management controller (saved snapshot vs live edits, non-disruptive filtering)
    let savedSnapshot = new Map();
    let currentCapFilter = 'all';
    let currentStatusFilter = 'all';
    let currentQuery = '';
    let initialized = false;

    function allTrackedControls() {
        return Array.from(document.querySelectorAll('#settings-section-api .api-key-card input'));
    }

    function controlKey(el) {
        if (el.type === 'radio') return `radio:${el.name}:${el.value}`;
        return el.id || el.name;
    }

    function readControlValue(el) {
        if (el.type === 'checkbox' || el.type === 'radio') return Boolean(el.checked);
        return (el.value || '').trim();
    }

    function captureSavedSnapshot() {
        savedSnapshot = new Map();
        allTrackedControls().forEach((el) => {
            savedSnapshot.set(controlKey(el), readControlValue(el));
        });
        document.querySelectorAll('#settings-section-api .api-key-card').forEach((card) => {
            const textInputs = card.querySelectorAll('input:not([type="checkbox"]):not([type="radio"])');
            const isSaved = Array.from(textInputs).some((i) => !!(i.value || '').trim());
            card.dataset.saved = isSaved ? 'true' : 'false';
        });
        refreshAllCardVisuals({ refilter: true });
    }

    function isCardDirty(card) {
        const inputs = card.querySelectorAll('input');
        for (const el of inputs) {
            const k = controlKey(el);
            if (!savedSnapshot.has(k)) continue;
            if (savedSnapshot.get(k) !== readControlValue(el)) return true;
        }
        return false;
    }

    function updateSingleCardVisual(card) {
        const textInputs = card.querySelectorAll('input:not([type="checkbox"]):not([type="radio"])');
        const hasLiveVal = Array.from(textInputs).some((i) => !!(i.value || '').trim());
        const isSaved = card.dataset.saved === 'true';
        const dirty = isCardDirty(card);

        card.classList.toggle('has-key', isSaved);
        card.classList.toggle('is-dirty', dirty);

        const dot = card.querySelector('.api-card-status-dot');
        const pill = card.querySelector('[data-state-pill]');
        if (dirty) {
            if (dot) dot.title = 'Unsaved changes';
            if (pill) {
                pill.textContent = (isSaved && !hasLiveVal) ? 'Clearing…' : 'Unsaved';
                pill.className = 'ak-state-pill is-dirty';
            }
        } else if (isSaved) {
            if (dot) dot.title = 'Configured (saved)';
            if (pill) {
                pill.textContent = 'Configured';
                pill.className = 'ak-state-pill is-configured';
            }
        } else {
            if (dot) dot.title = 'Not configured';
            if (pill) {
                pill.textContent = 'Unconfigured';
                pill.className = 'ak-state-pill';
            }
        }
    }

    function updateCountersAndStickyBar() {
        const cards = Array.from(document.querySelectorAll('#settings-section-api .api-key-card'));
        const total = cards.length;
        let savedConfigured = 0;
        let dirtyCount = 0;
        cards.forEach((c) => {
            if (c.dataset.saved === 'true') savedConfigured++;
            if (c.classList.contains('is-dirty')) dirtyCount++;
        });
        const savedUnconfigured = total - savedConfigured;

        const setTxt = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = String(val); };
        setTxt('ak-ov-total', total);
        setTxt('ak-ov-configured', savedConfigured);
        setTxt('ak-ov-unconfigured', savedUnconfigured);
        setTxt('api-count-all', total);
        setTxt('api-count-configured', savedConfigured);
        setTxt('api-count-not-configured', savedUnconfigured);
        setTxt('api-count-unsaved', dirtyCount);

        const dirtyChip = document.getElementById('ak-dirty-chip');
        const discardBtn = document.getElementById('btn-discard-api-keys');
        const saveBtn = document.getElementById('btn-save-settings');
        if (dirtyChip) {
            if (dirtyCount > 0) {
                dirtyChip.className = 'ai-state-chip modified';
                dirtyChip.innerHTML = `<i class="fa-solid fa-pen-to-square" aria-hidden="true"></i> ${dirtyCount} unsaved change${dirtyCount === 1 ? '' : 's'}`;
            } else {
                dirtyChip.className = 'ai-state-chip neutral';
                dirtyChip.innerHTML = `<i class="fa-regular fa-circle-check" aria-hidden="true"></i> All changes saved`;
            }
        }
        if (discardBtn) discardBtn.style.display = dirtyCount > 0 ? 'inline-flex' : 'none';
        if (saveBtn) {
            saveBtn.classList.toggle('is-dirty', dirtyCount > 0);
            saveBtn.innerHTML = dirtyCount > 0
                ? `<i class="fa-solid fa-floppy-disk" aria-hidden="true"></i> Save Changes (${dirtyCount})`
                : `<i class="fa-solid fa-floppy-disk" aria-hidden="true"></i> Save Settings`;
        }
    }

    function applyFilters() {
        const cards = Array.from(document.querySelectorAll('#settings-section-api .api-key-card'));
        const activeEl = document.activeElement;
        let visibleCount = 0;
        let visibleStandard = 0;
        let visibleEnterprise = 0;

        cards.forEach((card) => {
            const isSaved = card.dataset.saved === 'true';
            const dirty = card.classList.contains('is-dirty');
            const provider = (card.dataset.provider || '').toLowerCase();
            const types = (card.dataset.types || '').toLowerCase();
            const labelText = Array.from(card.querySelectorAll('label')).map((l) => l.textContent || '').join(' ').toLowerCase();

            // Never yank a card out from under the user while they are actively typing inside it!
            const containsFocus = Boolean(activeEl && card.contains(activeEl));

            let matchesStatus = true;
            if (currentStatusFilter === 'configured') matchesStatus = isSaved;
            else if (currentStatusFilter === 'not-configured') matchesStatus = !isSaved;
            else if (currentStatusFilter === 'unsaved') matchesStatus = dirty;

            let matchesCap = currentCapFilter === 'all' || types.split(/\s+/).includes(currentCapFilter);
            let matchesQuery = !currentQuery || provider.includes(currentQuery) || types.includes(currentQuery) || labelText.includes(currentQuery);

            const show = containsFocus || (matchesStatus && matchesCap && matchesQuery);
            card.style.display = show ? '' : 'none';
            if (show) {
                visibleCount++;
                if (card.closest('#ak-enterprise-section')) visibleEnterprise++;
                else visibleStandard++;
            }
        });

        const stdSec = document.getElementById('ak-standard-section');
        if (stdSec) stdSec.style.display = visibleStandard > 0 ? '' : 'none';

        const entSec = document.getElementById('ak-enterprise-section');
        if (entSec) entSec.style.display = visibleEnterprise > 0 ? '' : 'none';

        const emptyEl = document.getElementById('api-keys-empty-state');
        if (emptyEl) emptyEl.style.display = visibleCount === 0 ? 'flex' : 'none';

        const visEl = document.getElementById('ak-visible-count');
        if (visEl) visEl.textContent = `Showing ${visibleCount} of ${cards.length}`;

        const hasFilter = Boolean(currentQuery || currentCapFilter !== 'all' || currentStatusFilter !== 'all');
        const clearBtn = document.getElementById('ak-clear-filters');
        if (clearBtn) clearBtn.style.display = hasFilter ? 'inline-flex' : 'none';
    }

    function refreshAllCardVisuals(opts) {
        const cards = document.querySelectorAll('#settings-section-api .api-key-card');
        cards.forEach(updateSingleCardVisual);
        updateCountersAndStickyBar();
        if (opts && opts.refilter) applyFilters();
    }

    function resetFilters() {
        currentQuery = '';
        currentCapFilter = 'all';
        currentStatusFilter = 'all';
        const searchInput = document.getElementById('api-keys-search-input');
        const searchClear = document.getElementById('api-keys-search-clear');
        if (searchInput) searchInput.value = '';
        if (searchClear) searchClear.style.display = 'none';
        document.querySelectorAll('#settings-section-api .api-filter-pill').forEach((p) => {
            p.classList.toggle('active', p.dataset.filter === 'all');
        });
        document.querySelectorAll('#settings-section-api .ak-status-btn').forEach((b) => {
            b.classList.toggle('active', b.dataset.statusFilter === 'all');
        });
        applyFilters();
    }

    function discardChanges() {
        allTrackedControls().forEach((el) => {
            const k = controlKey(el);
            if (!savedSnapshot.has(k)) return;
            const val = savedSnapshot.get(k);
            if (el.type === 'checkbox' || el.type === 'radio') el.checked = Boolean(val);
            else el.value = String(val || '');
        });
        // Trigger X provider UI sync and MISP SSL warning sync
        const checkedX = document.querySelector('input[name="x-collector-provider"]:checked');
        if (checkedX) checkedX.dispatchEvent(new Event('change', { bubbles: true }));
        else {
            const clearBtn = document.getElementById('x-source-clear');
            if (clearBtn) clearBtn.click();
        }
        syncMispSslWarning();
        const mwdbErr = document.getElementById('mwdb-config-error');
        if (mwdbErr) { mwdbErr.hidden = true; mwdbErr.textContent = ''; }
        refreshAllCardVisuals({ refilter: true });
    }

    function syncMispSslWarning() {
        const chk = document.getElementById('misp-verify-ssl');
        const warn = document.getElementById('misp-ssl-warning');
        if (chk && warn) warn.hidden = Boolean(chk.checked);
    }

    const MWDB_MASK = '********';
    let mwdbServerConfigured = false;

    async function loadMwdbConfig() {
        const urlEl = document.getElementById('mwdb-url');
        const keyEl = document.getElementById('mwdb-key');
        if (!urlEl || !keyEl) return;
        try {
            const res = await fetch('/api/ti/mwdb/config', { credentials: 'same-origin' });
            if (!res.ok) return;
            const cfg = await res.json();
            mwdbServerConfigured = Boolean(cfg && cfg.configured);
            urlEl.value = (cfg && cfg.url) || '';
            keyEl.value = mwdbServerConfigured ? MWDB_MASK : '';
            if (mwdbServerConfigured) {
                keyEl.placeholder = 'Saved API key (enter new key to replace)';
            }
            captureSavedSnapshot();
        } catch (_) {
            // Keep unconfigured state when backend/auth unavailable
        }
    }

    async function saveMwdbConfigIfDirty() {
        const card = document.getElementById('ak-mwdb-card');
        const urlEl = document.getElementById('mwdb-url');
        const keyEl = document.getElementById('mwdb-key');
        const errEl = document.getElementById('mwdb-config-error');
        if (!card || !urlEl || !keyEl || !isCardDirty(card)) return { ok: true, skipped: true };
        if (errEl) { errEl.hidden = true; errEl.textContent = ''; }

        const url = (urlEl.value || '').trim();
        const rawKey = (keyEl.value || '').trim();
        const apiKeyToSend = (rawKey && rawKey !== MWDB_MASK) ? rawKey : '';

        try {
            const res = await fetch('/api/ti/mwdb/config', {
                method: 'PUT',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url, api_key: apiKeyToSend }),
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) {
                const msg = data.detail || data.error || `Failed to save MWDB config (HTTP ${res.status})`;
                if (errEl) { errEl.textContent = msg; errEl.hidden = false; }
                return { ok: false, error: msg };
            }
            mwdbServerConfigured = Boolean(data && data.configured);
            urlEl.value = (data && data.url) || '';
            keyEl.value = mwdbServerConfigured ? MWDB_MASK : '';
            return { ok: true };
        } catch (err) {
            const msg = (err && err.message) || 'Failed to save MWDB configuration.';
            if (errEl) { errEl.textContent = msg; errEl.hidden = false; }
            return { ok: false, error: msg };
        }
    }

    async function updateDeploymentStorageNotice() {
        const textEl = document.getElementById('ak-storage-text');
        if (!textEl) return;
        try {
            const res = await fetch('/api/auth/me', { credentials: 'same-origin' });
            if (!res.ok) return;
            const data = await res.json();
            if (data && data.server_mode) {
                const user = (data.user && data.user.username) ? ` (${data.user.username})` : '';
                textEl.textContent = `Team Server mode${user}: keys are encrypted with AES-256-GCM in your personal server vault.`;
            } else {
                textEl.textContent = 'Workstation mode: keys are saved locally on this device. Exported JSON is unencrypted—store securely.';
            }
        } catch (_) {
            // Keep default Workstation message
        }
    }

    function bindInteractions() {
        if (initialized) return;
        initialized = true;

        const cards = Array.from(document.querySelectorAll('#settings-section-api .api-key-card'));
        ['hash', 'domain', 'ip', 'url', 'infra', 'keyword', 'email', 'x-monitor'].forEach((cap) => {
            const badge = document.querySelector(`#settings-section-api .api-filter-pill[data-filter="${cap}"] .filter-count`);
            if (badge) {
                badge.textContent = String(cards.filter((c) => (c.dataset.types || '').toLowerCase().split(/\s+/).includes(cap)).length);
            }
        });

        // Targeted per-card updates on input (never rebuilds grid or hides active card)
        const gridRoot = document.getElementById('ak-workbench');
        if (gridRoot) {
            gridRoot.addEventListener('input', (e) => {
                const card = e.target.closest('.api-key-card');
                if (!card) return;
                updateSingleCardVisual(card);
                updateCountersAndStickyBar();
            });
            gridRoot.addEventListener('change', (e) => {
                const card = e.target.closest('.api-key-card');
                if (!card) return;
                updateSingleCardVisual(card);
                updateCountersAndStickyBar();
            });
        }

        // Search
        const searchInput = document.getElementById('api-keys-search-input');
        const searchClear = document.getElementById('api-keys-search-clear');
        if (searchInput) {
            searchInput.addEventListener('input', (e) => {
                currentQuery = (e.target.value || '').trim().toLowerCase();
                if (searchClear) searchClear.style.display = currentQuery ? 'inline-flex' : 'none';
                applyFilters();
            });
        }
        if (searchClear) {
            searchClear.addEventListener('click', () => {
                if (searchInput) {
                    searchInput.value = '';
                    currentQuery = '';
                    searchClear.style.display = 'none';
                    applyFilters();
                    searchInput.focus();
                }
            });
        }

        // Capability filter pills
        document.querySelectorAll('#settings-section-api .api-filter-pill').forEach((pill) => {
            pill.addEventListener('click', () => {
                document.querySelectorAll('#settings-section-api .api-filter-pill').forEach((p) => p.classList.remove('active'));
                pill.classList.add('active');
                currentCapFilter = (pill.dataset.filter || 'all').toLowerCase();
                applyFilters();
            });
        });

        // Status filter buttons
        document.querySelectorAll('#settings-section-api .ak-status-btn').forEach((btn) => {
            btn.addEventListener('click', () => {
                document.querySelectorAll('#settings-section-api .ak-status-btn').forEach((b) => b.classList.remove('active'));
                btn.classList.add('active');
                currentStatusFilter = (btn.dataset.statusFilter || 'all').toLowerCase();
                applyFilters();
            });
        });

        document.getElementById('ak-clear-filters')?.addEventListener('click', resetFilters);
        document.getElementById('ak-empty-reset-btn')?.addEventListener('click', resetFilters);
        document.getElementById('btn-discard-api-keys')?.addEventListener('click', discardChanges);

        // Keyboard-accessible eye / eye-slash toggles
        document.querySelectorAll('#settings-section-api .btn-toggle-key-mask').forEach((btn) => {
            btn.addEventListener('click', (e) => {
                e.preventDefault();
                const input = btn.closest('.api-input-wrapper')?.querySelector('input');
                if (!input) return;
                const reveal = input.type === 'password';
                input.type = reveal ? 'text' : 'password';
                btn.setAttribute('aria-pressed', reveal ? 'true' : 'false');
                btn.title = reveal ? 'Hide key' : 'Show key';
                const icon = btn.querySelector('i');
                if (icon) icon.className = reveal ? 'fa-solid fa-eye-slash' : 'fa-solid fa-eye';
            });
        });

        // Warn on tab unload if there are unsaved API key edits
        window.addEventListener('beforeunload', (e) => {
            const dirtyCards = document.querySelectorAll('#settings-section-api .api-key-card.is-dirty').length;
            if (dirtyCards > 0) {
                e.preventDefault();
                e.returnValue = '';
            }
        });

        document.getElementById('misp-verify-ssl')?.addEventListener('change', syncMispSslWarning);
        syncMispSslWarning();
        updateDeploymentStorageNotice();
        loadMwdbConfig();
    }

    // Render synchronously so app.js finds every input ID immediately
    renderAll();
    bindInteractions();

    window.MantisApiKeysUI = {
        captureSavedSnapshot,
        refreshAllCardVisuals,
        applyFilters,
        resetFilters,
        discardChanges,
        updateDeploymentStorageNotice,
        loadMwdbConfig,
        saveMwdbConfigIfDirty,
        syncMispSslWarning,
        hasUnsavedChanges: () => document.querySelectorAll('#settings-section-api .api-key-card.is-dirty').length > 0,
    };
})();

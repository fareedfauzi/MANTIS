/**
 * MANTIS API Keys & Integrations — Flat Hairline Provider List + Settings Hub Sync
 *
 * Keeps every existing input ID (#vt-key, #abuseipdb-key, #netapi-key, #misp-url,
 * #misp-key, #misp-verify-ssl, #mwdb-url, #mwdb-key, #twitter-key, #x-official-key,
 * #btn-save-settings, #btn-export-api-keys, #btn-import-api-keys, #btn-test-netapi)
 * in the DOM synchronously before app.js initializes.
 */
(function () {
    'use strict';

    const MANTIS_NATIVE_LOGO = 'android-chrome-192x192.png';
    const LOGO_BASE = 'assets/provider-logos/';

    // Category -> default Material Symbols Outlined fallback icon (final fallback: 'api')
    const CATEGORY_FALLBACK_ICONS = {
        'Infrastructure': 'lan',
        'DNS': 'dns',
        'Malware': 'bug_report',
        'Sandbox': 'fingerprint',
        'Reputation': 'shield',
        'Threat Intel': 'radar',
        'OSINT': 'radar',
        'Threat Knowledge': 'radar',
        'Threat Reports': 'radar',
        'Ransomware': 'radar',
        'Web Analysis': 'language',
        'Web Archive': 'language',
        'Phishing': 'language',
        'Honeypot & DNS': 'sensors',
        'Exposure': 'security',
        'Breach Intel': 'key',
        'Code Intel': 'code',
        'Social OSINT': 'forum',
        'Self-Hosted': 'storage',
    };

    const BUILTIN_SOURCES = [
        { name: 'crt.sh', logo: null, fallbackIcon: 'verified_user', cat: 'Infrastructure', desc: 'Certificates of a domain and its subdomains in Certificate Transparency logs.', caps: ['domain', 'infra'] },
        { name: 'RIPEstat', logo: 'ripestat.png', fallbackIcon: 'lan', cat: 'Infrastructure', desc: 'Origin network, announced prefixes and registration of IP addresses and AS numbers, from the RIPE NCC.', caps: ['ip', 'infra'] },
        { name: 'OpenPhish', logo: null, fallbackIcon: 'phishing', cat: 'Phishing', desc: 'Local copy of the free Community Feed, updated with the reputation feeds. Its terms allow personal use only.', caps: ['url', 'domain'] },
        { name: 'ThreatActorUsernames', logo: null, fallbackIcon: 'person_search', cat: 'Threat Knowledge', desc: 'User names that a community saw in forums and channels. A name is no identity.', caps: ['keyword', 'threat_actor'] },
        { name: 'MISP Galaxy', logo: 'misp.png', fallbackIcon: 'radar', cat: 'Threat Knowledge', desc: 'Adversary clusters, malware families, tools, and ATT&CK mappings.', caps: ['keyword'] },
        { name: 'Ransomware.live', logo: 'ransomwarelive.png', fallbackIcon: 'radar', cat: 'Ransomware', desc: 'Ransomware groups and the victims they claim, from the public API without a key. Its terms allow free use only for non-commercial purposes.', caps: ['domain', 'keyword', 'threat_actor'] },
        { name: 'RansomLook', logo: 'ransomlook.png', fallbackIcon: 'radar', cat: 'Ransomware', desc: 'Ransomware groups, actors and victim claims seen on leak sites. CC BY 4.0.', caps: ['keyword', 'threat_actor'] },
        { name: 'TweetFeed', logo: null, fallbackIcon: 'rss_feed', cat: 'Social OSINT', desc: 'Indicators that researchers posted on X in the last 365 days. Community reports, no verdicts.', caps: ['ip', 'domain', 'url', 'hash'] },
        { name: 'ORKL CTI', logo: 'orkl.png', fallbackIcon: 'radar', cat: 'Threat Reports', desc: 'References to published threat reports, found by a full-text search.', caps: ['ip', 'domain', 'url', 'keyword', 'cve', 'threat_actor'] },
        { name: 'Internet Archive', logo: 'internetarchive.svg', fallbackIcon: 'language', cat: 'Web Archive', desc: 'Availability and capture dates of the Wayback Machine. Archived pages are not loaded.', caps: ['domain', 'url'] },
        { name: 'Common Crawl', logo: 'commoncrawl.png', fallbackIcon: 'language', cat: 'Web Archive', desc: 'Captures of a domain in the newest Common Crawl index.', caps: ['domain'] },
        { name: 'SANS ISC', logo: 'sansisc.png', fallbackIcon: 'shield', cat: 'Reputation', desc: 'Firewall reports and network context for IP addresses, and when a domain was first seen.', caps: ['ip', 'domain'] },
        { name: 'Malware.News', logo: 'malwarenews.png', fallbackIcon: 'radar', cat: 'CTI Articles', desc: 'Aggregated malware research and threat-intelligence publications.', caps: ['keyword'] },
        { name: 'Local RSS', logo: null, nativeMantis: true, cat: 'CTI Feeds', desc: 'Configured security RSS feeds cached in the local CTI store.', caps: ['keyword'] },
        { name: 'CTI Articles', logo: null, nativeMantis: true, cat: 'CTI Collection', desc: 'Locally indexed threat-intelligence articles and IOC extracts.', caps: ['keyword'] },
        { name: 'Local YARA Rules', logo: null, nativeMantis: true, cat: 'Detection', desc: 'Synced YARA rule repositories available for local scanning and lookup.', caps: ['hash', 'keyword'] },
    ];

    const STANDARD_PROVIDERS = [
        { id: 'virustotal', inputId: 'vt-key', name: 'VirusTotal', logo: 'virustotal.svg', fallbackIcon: 'fingerprint', cat: 'Reputation', desc: 'Multi-engine AV detections, passive DNS, TLS certs, and communicating samples.', types: ['ip', 'domain', 'hash', 'url'], placeholder: 'Enter VirusTotal API Key', docUrl: 'https://www.virustotal.com/gui/user/username/apikey', docLabel: 'Get Key' },
        { id: 'abuse.ch threatfox', inputId: 'abusech-key', name: 'abuse.ch (ThreatFox · URLhaus · MalwareBazaar · YARAify)', logo: null, fallbackIcon: 'bug_report', cat: 'Malware', desc: 'One free Auth-Key for ThreatFox, URLhaus (URLs and SHA-256 hashes), MalwareBazaar and YARAify, also for the Sample Downloader.', types: ['ip', 'domain', 'hash', 'url', 'keyword'], placeholder: 'Enter abuse.ch Auth-Key', docUrl: 'https://auth.abuse.ch/', docLabel: 'Get Auth-Key' },
        { id: 'shodan', inputId: 'shodan-key', name: 'Shodan', logo: 'shodan.png', fallbackIcon: 'lan', cat: 'Infrastructure', desc: 'Internet-wide host banners, open ports, SSL certs, and C2 fingerprint pivots.', types: ['ip', 'infra'], placeholder: 'Enter Shodan API Key', docUrl: 'https://developer.shodan.io/api', docLabel: 'Get Key', accessCheck: 'shodan' },
        { id: 'censys search', inputId: 'censys-key', name: 'Censys Search', logo: 'censys.png', fallbackIcon: 'lan', cat: 'Infrastructure', desc: 'Host services, TLS certificates and host history. Searches beyond single hosts need a paid plan.', types: ['ip', 'domain', 'infra'], placeholder: 'Enter Censys Personal Access Token', docUrl: 'https://docs.censys.com/reference/get-started', docLabel: 'Get Key', accessCheck: 'censys' },
        { id: 'greynoise', inputId: 'greynoise-key', name: 'GreyNoise', logo: 'greynoise.png', fallbackIcon: 'sensors', cat: 'Reputation', desc: 'Internet scanners and known business services among public IPv4 addresses. Free accounts have 50 lookups a week.', types: ['ip', 'infra'], placeholder: 'Enter GreyNoise API Key', docUrl: 'https://docs.greynoise.io/', docLabel: 'Get Key' },
        { id: 'alienvault otx', inputId: 'otx-key', name: 'AlienVault OTX', logo: 'otx.png', fallbackIcon: 'radar', cat: 'OSINT', desc: 'Community threat pulses, passive DNS, and multi-indicator enrichment.', types: ['ip', 'domain', 'hash', 'keyword'], placeholder: 'Enter OTX API Key', docUrl: 'https://otx.alienvault.com/api', docLabel: 'Get Key' },
        { id: 'abuseipdb', inputId: 'abuseipdb-key', name: 'AbuseIPDB', logo: 'abuseipdb.png', fallbackIcon: 'shield', cat: 'Reputation', desc: 'Crowdsourced abusive IP confidence scores and recent attack reports.', types: ['ip'], placeholder: 'Enter AbuseIPDB API Key', docUrl: 'https://www.abuseipdb.com/api', docLabel: 'Get Key' },
        { id: 'urlscan.io', inputId: 'urlscan-key', name: 'URLScan.io', logo: 'urlscan.png', fallbackIcon: 'language', cat: 'Web Analysis', desc: 'Existing scans of pages: addresses, networks, verdicts and technologies. MANTIS never submits a scan.', types: ['ip', 'domain', 'url', 'keyword', 'infra'], placeholder: 'Enter URLScan.io API Key', docUrl: 'https://urlscan.io/', docLabel: 'Get Key', accessCheck: 'urlscan' },
        {
            id: 'netapi', inputId: 'netapi-key', name: 'NetAPI', optionalLabel: 'Optional Token', logo: 'netapi.png', fallbackIcon: 'sensors', cat: 'Honeypot & DNS',
            desc: 'Attackers seen by honeypots, compromised domains and new domains, free under CC BY 4.0. A token adds details of a domain or an address, only on a click.',
            types: ['ip', 'domain', 'url', 'keyword', 'infra'],
            placeholder: 'Optional NetAPI Bearer Token (lookup-domain & lookup-ip)',
            docUrl: 'https://netapi.com/help/api/', docLabel: 'API Docs',
            hasTestButton: true,
        },
        { id: 'fofa pro', inputId: 'fofa-key', name: 'FOFA Pro', logo: null, fallbackIcon: 'lan', cat: 'Infrastructure', desc: 'Searches for exposed services, titles, icons and certificates in Infrastructure Search and hunting. Not part of IP and domain lookups.', types: ['infra'], accessCheck: 'fofa', placeholder: 'Enter FOFA API Key', docUrl: 'https://fofa.info/', docLabel: 'Get Key' },
        { id: 'validin', inputId: 'validin-key', name: 'Validin', logo: null, fallbackIcon: 'dns', cat: 'Infrastructure', desc: 'Reputation and DNS history of addresses and domains. Certificates, pages and registrations load on request.', types: ['ip', 'domain', 'infra'], placeholder: 'Enter Validin API Key', docUrl: 'https://docs.validin.com/docs/manage-api-keys', docLabel: 'Get Key', accessCheck: 'validin' },
        { id: 'silent push', inputId: 'silentpush-key', name: 'Silent Push', logo: 'silentpush.png', fallbackIcon: 'dns', cat: 'Infrastructure', desc: 'Risk scores, reputation, registration and network data of addresses and domains. An API key is required.', types: ['ip', 'domain', 'infra'], placeholder: 'Enter Silent Push API Key', docUrl: 'https://help.silentpush.com/docs/get-started-with-api', docLabel: 'Get Key' },
        { id: 'netlas.io', inputId: 'netlas-key', name: 'Netlas.io', logo: 'netlas.png', fallbackIcon: 'lan', cat: 'Infrastructure', desc: 'Attack-surface host/response scanning and certificate queries.', types: ['domain', 'ip', 'infra'], accessCheck: 'netlas', placeholder: 'Enter Netlas API Key', docUrl: 'https://app.netlas.io/profile/', docLabel: 'Get Key' },
        { id: 'zoomeye', inputId: 'zoomeye-key', name: 'ZoomEye', logo: 'zoomeye.png', fallbackIcon: 'lan', cat: 'Infrastructure', desc: 'Exposed services, web components, and C2 host discovery.', types: ['domain', 'ip'], accessCheck: 'zoomeye', placeholder: 'Enter ZoomEye API Key', docUrl: 'https://www.zoomeye.ai/', docLabel: 'Get Key' },
        { id: 'driftnet', inputId: 'driftnet-key', name: 'Driftnet', logo: 'driftnet.png', fallbackIcon: 'lan', cat: 'Infrastructure', desc: 'Services, DNS records and networks that Driftnet observed on the internet.', types: ['ip', 'domain', 'infra'], placeholder: 'Enter Driftnet API Token', docUrl: 'https://driftnet.io/api-docs/getting-started', docLabel: 'Get Key', accessCheck: 'driftnet' },
        { id: 'dnsdumpster', inputId: 'dnsdumpster-key', name: 'DNSDumpster', logo: 'dnsdumpster.png', fallbackIcon: 'dns', cat: 'DNS', desc: 'DNS records of a domain. The domain map loads on request and needs a paid plan.', types: ['domain', 'infra'], placeholder: 'Enter DNSDumpster API Key', docUrl: 'https://dnsdumpster.com/developer/', docLabel: 'Get Key' },
        { id: 'leakix', inputId: 'leakix-key', name: 'LeakIX', logo: null, fallbackIcon: 'security', cat: 'Exposure', desc: 'Observed services and reported exposures of addresses and domains. Contents of exposures are never kept.', types: ['ip', 'domain'], placeholder: 'Enter LeakIX API Key', docUrl: 'https://docs.leakix.net/docs/api/authentication/', docLabel: 'Get Key' },
        { id: 'pulsedive', inputId: 'pulsedive-key', name: 'Pulsedive', logo: 'pulsedive.png', fallbackIcon: 'radar', cat: 'OSINT', desc: 'Risk scoring, threat feeds, and passive indicator enrichment.', types: ['ip', 'domain', 'url', 'keyword', 'infra'], placeholder: 'Enter Pulsedive API Key', docUrl: 'https://pulsedive.com/', docLabel: 'Get Key' },
        { id: 'hatching triage', inputId: 'triage-key', name: 'Hatching Triage', logo: 'triage.png', fallbackIcon: 'fingerprint', cat: 'Sandbox', desc: 'Automated malware sandbox reports, configs, and behavioral IOCs.', types: ['keyword', 'hash'], placeholder: 'Enter Hatching Triage API Key', docUrl: 'https://tria.ge/dashboard/api', docLabel: 'Get Key' },
        { id: 'hybrid analysis', inputId: 'ha-key', name: 'Hybrid Analysis', logo: 'hybridanalysis.png', fallbackIcon: 'fingerprint', cat: 'Sandbox', desc: 'Dynamic malware analysis verdicts, extracted strings, and network IOCs.', types: ['hash'], placeholder: 'Enter Hybrid Analysis API Key', docUrl: 'https://hybrid-analysis.com/', docLabel: 'Get Key' },
        { id: 'malshare', inputId: 'malshare-key', name: 'MalShare', logo: null, fallbackIcon: 'bug_report', cat: 'Malware', desc: 'Community malware sample repository and hash/source lookups.', types: ['hash', 'keyword'], placeholder: 'Enter MalShare API Key', docUrl: 'https://malshare.com/', docLabel: 'Get Key' },
        { id: 'kaspersky tip', inputId: 'tip-key', name: 'Kaspersky TIP', logo: 'kaspersky.svg', fallbackIcon: 'radar', cat: 'Threat Intel', desc: 'Commercial reputation, relationships, threat actors and reports. Which services answer depends on the subscription.', types: ['ip', 'domain', 'url', 'hash', 'keyword'], placeholder: 'Enter Kaspersky TIP API Key', docUrl: 'https://tip.kaspersky.com/account', docLabel: 'Get Key', accessCheck: 'ktip' },
        { id: 'threatbook', inputId: 'threatbook-key', name: 'ThreatBook Community', logo: 'threatbook.png', fallbackIcon: 'radar', cat: 'Threat Intel', desc: 'Community IP Report for IPv4 and IPv6, 50 free requests per day. Bind the public IP address of this MANTIS server to the key in your ThreatBook account.', types: ['ip'], placeholder: 'Enter ThreatBook API Key', docUrl: 'https://x.threatbook.com/', docLabel: 'Get Key' },
        { id: 'threatcluster', inputId: 'threatcluster-key', name: 'ThreatCluster', logo: 'threatcluster.png', fallbackIcon: 'hub', cat: 'Threat Intel', desc: 'Clusters of threat reports that mention an IP address, domain or hash. The plan decides how far back it looks.', types: ['ip', 'domain', 'hash'], accessCheck: 'threatcluster', placeholder: 'Enter ThreatCluster API Key (tc_live_...)', docUrl: 'https://threatcluster.io/api', docLabel: 'Get Key' },
        { id: 'etugen', inputId: 'etugen-key', name: 'Etugen', logo: 'etugen.png', fallbackIcon: 'lan', cat: 'Infrastructure', desc: 'Threat observations, services and DNS data of addresses and domains. Usage is shown only at app.etugen.io/usage.', types: ['ip', 'domain', 'infra'], placeholder: 'Enter Etugen API Key', docUrl: 'https://app.etugen.io/usage', docLabel: 'Key & Usage' },
        { id: 'ransomware.live pro', inputId: 'rwlive-key', name: 'Ransomware.live PRO', logo: 'ransomwarelive.png', fallbackIcon: 'radar', cat: 'Ransomware', desc: 'Optional. A key uses API-PRO instead of the public API for the same lookups. Its terms ask for a written approval of commercial use.', types: ['domain', 'keyword', 'threat_actor'], placeholder: 'Enter Ransomware.live PRO API Key', docUrl: 'https://api-pro.ransomware.live/docs', docLabel: 'Get Key' },
        { id: 'phishstats', inputId: 'phishstats-key', name: 'PhishStats', optionalLabel: 'Optional Key', logo: 'phishstats.png', fallbackIcon: 'language', cat: 'Phishing', desc: 'Reported phishing URLs with score and hosting data. The key is optional. PhishStats documents 50 requests a day without a key and 150 with a free key.', types: ['url', 'domain', 'ip'], placeholder: 'Enter PhishStats API Key', docUrl: 'https://phishstats.info/api-docs', docLabel: 'Get Key' },
        { id: 'leak-lookup', inputId: 'leaklookup-key', name: 'Leak-Lookup', logo: 'leaklookup.png', fallbackIcon: 'key', cat: 'Breach Intel', desc: 'Data breach exposure lookup by domain or keyword.', types: ['domain', 'keyword'], placeholder: 'Enter Leak-Lookup API Key', docUrl: 'https://leak-lookup.com/docs/search', docLabel: 'Get Key' },
        { id: 'nvd', inputId: 'nvd-key', name: 'NVD', logo: null, fallbackIcon: 'shield', cat: 'Vulnerabilities', desc: 'Optional. Raises the request limit for CVE details and change history from 5 to 50 per 30 seconds.', types: ['keyword'], placeholder: 'Enter NVD API Key', docUrl: 'https://nvd.nist.gov/developers/request-an-api-key', docLabel: 'Get Key' },
        { id: 'vulncheck', inputId: 'vulncheck-key', name: 'VulnCheck KEV', logo: null, fallbackIcon: 'shield', cat: 'Vulnerabilities', desc: 'Reports of exploitation, including CVEs that are not in the CISA catalog.', types: ['keyword'], placeholder: 'Enter VulnCheck API Token', docUrl: 'https://docs.vulncheck.com/community/vulncheck-kev/introduction', docLabel: 'Get Key' },
        { id: 'github token', inputId: 'github-key', name: 'GitHub Token', logo: 'github.svg', fallbackIcon: 'code', cat: 'Code Intel', desc: 'Authenticated GitHub API rate limits for PoC and threat-hunting repo searches.', types: ['keyword'], placeholder: 'Enter GitHub Personal Access Token', docUrl: 'https://docs.github.com/en/rest/authentication/authenticating-to-the-rest-api?apiVersion=2026-03-10', docLabel: 'Get Key' },
        {
            id: 'x / twitter', name: 'X / Twitter', logo: 'x.svg', fallbackIcon: 'forum', cat: 'Social OSINT',
            desc: 'X Monitor collects through TwitterAPI.io or the Official X API v2. IOC Search does not use these keys.',
            types: ['x-monitor'],
            docUrl: 'https://docs.x.com/x-api/introduction', docLabel: 'Official X API',
            kind: 'x_twitter',
        },
    ];

    const SELF_HOSTED_META = {
        misp: { logo: 'misp.png', fallbackIcon: 'storage', cat: 'Self-Hosted' },
        mwdb: { logo: null, fallbackIcon: 'storage', cat: 'Self-Hosted' },
    };

    const CAP_LABELS = {
        hash: 'Hash', domain: 'Domain', ip: 'IP', url: 'URL',
        infra: 'Infra', keyword: 'Keyword', email: 'Email', 'x-monitor': 'X Monitor',
    };

    function esc(v) {
        return String(v == null ? '' : v)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    // Global helper so failed local logo loads automatically switch to capability Material Symbol
    window.MantisFallbackLogo = function (imgEl, symbol) {
        if (!imgEl || !imgEl.parentElement) return;
        const box = imgEl.parentElement;
        const iconName = symbol || 'api';
        box.classList.add('ak-logo-fallback');
        box.setAttribute('aria-hidden', 'true');
        box.innerHTML = `<span class="material-symbols-outlined">${esc(iconName)}</span>`;
    };

    function resolveFallbackIcon(entry) {
        if (entry && entry.fallbackIcon) return entry.fallbackIcon;
        if (entry && entry.cat && CATEGORY_FALLBACK_ICONS[entry.cat]) return CATEGORY_FALLBACK_ICONS[entry.cat];
        return 'api';
    }

    function renderProviderLogo(entry, name) {
        if (entry && entry.nativeMantis) {
            return `<span class="ak-logo-box"><img class="ak-logo-img" src="${MANTIS_NATIVE_LOGO}" alt="${esc(name)} logo" loading="lazy" decoding="async"></span>`;
        }
        const sym = resolveFallbackIcon(entry);
        const logoFile = entry && entry.logo;
        if (!logoFile) {
            return `<span class="ak-logo-box ak-logo-fallback" aria-hidden="true"><span class="material-symbols-outlined">${esc(sym)}</span></span>`;
        }
        const src = `${LOGO_BASE}${logoFile}`;
        return `<span class="ak-logo-box"><img class="ak-logo-img" src="${esc(src)}" alt="${esc(name)} logo" loading="lazy" decoding="async" onerror="window.MantisFallbackLogo(this,'${esc(sym)}')"></span>`;
    }

    /** The logo of a provider for other pages, found by the start of its name. The text beside it names the provider, so the picture has no text of its own. */
    window.MantisProviderLogo = name => {
        const wanted = String(name || '').toLowerCase(), entry = wanted && [...STANDARD_PROVIDERS, ...BUILTIN_SOURCES].find(p => String(p.name).toLowerCase().startsWith(wanted));
        return renderProviderLogo(entry || null, name).replace(/ alt="[^"]*"/, ' alt=""');
    };

    function fmtCapsInline(types) {
        return types.map((t) => CAP_LABELS[t] || t.toUpperCase()).join(' · ');
    }

    // The other providers share the check in ioc-observations.js.
    const ACCESS_BUTTON = {
        ktip: 'data-ktx="access" title="Reads token, agreement and license state with three requests"',
        shodan: 'data-shx="access" title="Reads plan and credits with one request that costs no credits"'
    };

    function renderStandardRow(p) {
        const metaLine = fmtCapsInline(p.types);
        const logoHtml = renderProviderLogo(p, p.name);

        if (p.kind === 'x_twitter') {
            return `
                <div class="form-group api-key-card ak-list-row" data-provider="${esc(p.id)}" data-types="${esc(p.types.join(' '))}" data-saved="false">
                    <div class="ak-list-main">
                        <div class="ak-list-identity">
                            ${logoHtml}
                            <div class="ak-list-info">
                                <div class="ak-list-title-line">
                                    <strong class="ak-list-name">X / Twitter</strong>
                                    <span class="ak-sep">·</span>
                                    <span class="ak-list-cat">${esc(p.cat)}</span>
                                </div>
                                <div class="ak-list-desc">${esc(p.desc)}</div>
                                <div class="ak-list-meta">${esc(metaLine)}</div>
                            </div>
                        </div>
                        <div class="ak-list-actions">
                            <span class="ak-status-indicator" data-state-indicator>
                                <span class="ak-status-dot" aria-hidden="true"></span>
                                <span data-state-text>Missing key</span>
                            </span>
                            <button type="button" class="ak-act-btn ak-edit-toggle" data-toggle-editor>
                                <span class="material-symbols-outlined" aria-hidden="true">key</span> <span>Add Key</span>
                            </button>
                            <a href="${esc(p.docUrl)}" target="_blank" rel="noopener noreferrer" class="ak-act-icon" title="${esc(p.docLabel)}" aria-label="${esc(p.docLabel)}">
                                <span class="material-symbols-outlined" aria-hidden="true">open_in_new</span>
                            </a>
                        </div>
                    </div>
                    <div class="ak-row-editor" hidden>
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
                                        <span class="material-symbols-outlined" aria-hidden="true">visibility</span>
                                    </button>
                                </div>
                                <div class="ak-field-helper">TwitterAPI.io states that its service was permanently discontinued on December 19, 2026. Choose the Official X API for X Monitor. A saved key stays here.</div>
                            </div>
                            <div class="x-source-field ak-sub-field" data-x-source="x_official" hidden>
                                <label for="x-official-key">Official X API v2 bearer token</label>
                                <div class="api-input-wrapper ak-input-wrap">
                                    <input type="password" id="x-official-key" class="ak-input" placeholder="Enter Official X API v2 bearer token" autocomplete="new-password" spellcheck="false">
                                    <button type="button" class="btn-toggle-key-mask ak-eye-btn" title="Show key" aria-label="Toggle Official X API v2 bearer token visibility" aria-pressed="false">
                                        <span class="material-symbols-outlined" aria-hidden="true">visibility</span>
                                    </button>
                                </div>
                                <div class="ak-field-helper">Requires an X Developer account with API v2 bearer token access.</div>
                            </div>
                        </div>
                    </div>
                </div>
            `;
        }

        const testBtnHtml = p.hasTestButton
            ? `<button type="button" id="btn-test-netapi" class="ak-act-btn" title="Test NetAPI connection and inspect account tier/limits">
                <span class="material-symbols-outlined" aria-hidden="true">sync</span> Test
               </button>`
            : '';

        return `
            <div class="form-group api-key-card ak-list-row" data-provider="${esc(p.id)}" data-types="${esc(p.types.join(' '))}" data-saved="false">
                <div class="ak-list-main">
                    <div class="ak-list-identity">
                        ${logoHtml}
                        <div class="ak-list-info">
                            <div class="ak-list-title-line">
                                <label for="${esc(p.inputId)}" class="ak-list-name">${esc(p.name)}</label>
                                <span class="ak-sep">·</span>
                                <span class="ak-list-cat">${esc(p.cat)}</span>
                            </div>
                            <div class="ak-list-desc">${esc(p.desc)}</div>
                            <div class="ak-list-meta">${esc(metaLine)}</div>
                            ${p.hasTestButton ? '<div id="netapi-status-badge" class="ak-conn-status"></div>' : ''}
                        </div>
                    </div>
                    <div class="ak-list-actions">
                        <span class="ak-status-indicator" data-state-indicator>
                            <span class="ak-status-dot" aria-hidden="true"></span>
                            <span data-state-text>${p.optionalLabel ? 'Free tier' : 'Missing key'}</span>
                        </span>
                        <button type="button" class="ak-act-btn ak-edit-toggle" data-toggle-editor>
                            <span class="material-symbols-outlined" aria-hidden="true">key</span> <span>Add Key</span>
                        </button>
                        ${testBtnHtml}
                        ${p.accessCheck ? `<button type="button" class="ak-act-btn" ${ACCESS_BUTTON[p.accessCheck] || `data-access="${p.accessCheck}" title="${p.accessCheck === 'validin' ? 'Reads the remaining quota' : 'Reads the plan and the remaining quota'} with ${p.accessCheck === 'netlas' ? 'two requests' : 'one request'}"`}><span class="material-symbols-outlined" aria-hidden="true">sync</span> Check Access</button>` : ''}
                        <a href="${esc(p.docUrl)}" target="_blank" rel="noopener noreferrer" class="ak-act-icon" title="${esc(p.docLabel)} — ${esc(p.name)}" aria-label="${esc(p.docLabel)} for ${esc(p.name)}">
                            <span class="material-symbols-outlined" aria-hidden="true">open_in_new</span>
                        </a>
                    </div>
                </div>
                ${p.accessCheck ? `<div id="${p.accessCheck}-access" class="ktx-access"></div>` : ''}
                <div class="ak-row-editor" hidden>
                    <div class="api-input-wrapper ak-input-wrap">
                        <input type="password" id="${esc(p.inputId)}" class="ak-input" placeholder="${esc(p.placeholder)}" autocomplete="new-password" spellcheck="false">
                        <button type="button" class="btn-toggle-key-mask ak-eye-btn" title="Show key" aria-label="Toggle ${esc(p.name)} key visibility" aria-pressed="false">
                            <span class="material-symbols-outlined" aria-hidden="true">visibility</span>
                        </button>
                    </div>
                </div>
            </div>
        `;
    }

    function renderKeylessRow(s) {
        return `
            <div class="ak-list-row ak-keyless-row" data-keyless="true" data-provider="${esc(s.name.toLowerCase())}" data-types="${esc(s.caps.join(' '))}" hidden>
                <div class="ak-list-main">
                    <div class="ak-list-identity">
                        ${renderProviderLogo(s, s.name)}
                        <div class="ak-list-info">
                            <div class="ak-list-title-line">
                                <strong class="ak-list-name">${esc(s.name)}</strong>
                                <span class="ak-sep">·</span>
                                <span class="ak-list-cat">${esc(s.cat)}</span>
                            </div>
                            <div class="ak-list-desc">${esc(s.desc)}</div>
                            <div class="ak-list-meta">Free · No API key required · ${esc(fmtCapsInline(s.caps))}</div>
                        </div>
                    </div>
                    <div class="ak-list-actions">
                        <span class="ak-status-indicator is-ready">
                            <span class="ak-status-dot" aria-hidden="true"></span>
                            <span>Available</span>
                        </span>
                    </div>
                </div>
            </div>
        `;
    }

    function renderEnterpriseSection() {
        return `
            <div id="ak-enterprise-section">
                <div class="ak-section-head">
                    <h4>Self-Hosted Integrations</h4>
                    <p>Your own MISP and MWDB instances, with their address and key.</p>
                </div>

                <div class="ak-cards-stack">
                    <div class="form-group api-key-card ak-list-row ak-always-open" data-provider="misp" data-types="ip domain url hash" data-saved="false">
                        <div class="ak-list-main">
                            <div class="ak-list-identity">
                                ${renderProviderLogo(SELF_HOSTED_META.misp, 'MISP Instance')}
                                <div class="ak-list-info">
                                    <div class="ak-list-title-line">
                                        <label for="misp-url" class="ak-list-name">MISP Instance</label>
                                        <span class="ak-sep">·</span>
                                        <span class="ak-list-cat">Self-Hosted</span>
                                    </div>
                                    <div class="ak-list-desc">Connect an internal MISP instance for event correlation, sightings, and indicator lookups.</div>
                                </div>
                            </div>
                            <div class="ak-list-actions">
                                <span class="ak-status-indicator" data-state-indicator>
                                    <span class="ak-status-dot" aria-hidden="true"></span>
                                    <span data-state-text>Unconfigured</span>
                                </span>
                                <button type="button" class="ak-act-btn" data-misp-access title="Reads the version of the saved instance with one request"><span class="material-symbols-outlined" aria-hidden="true">sync</span> Check Access</button>
                                <a href="https://www.misp-project.org/" target="_blank" rel="noopener noreferrer" class="ak-act-icon" title="MISP Documentation" aria-label="MISP Documentation">
                                    <span class="material-symbols-outlined" aria-hidden="true">open_in_new</span>
                                </a>
                            </div>
                        </div>
                        <div class="ak-row-editor ak-row-editor-inline">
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
                                            <span class="material-symbols-outlined" aria-hidden="true">visibility</span>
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
                                <div id="misp-access" class="ktx-access"></div>
                                <div class="ak-ssl-warning" id="misp-ssl-warning" hidden>
                                    <span class="material-symbols-outlined" aria-hidden="true">warning</span>
                                    <span>TLS certificate verification is disabled. Connections to this MISP instance are vulnerable to man-in-the-middle interception.</span>
                                </div>
                            </div>
                        </div>
                    </div>

                    <div class="form-group api-key-card ak-list-row ak-always-open" data-provider="mwdb" data-types="hash" data-saved="false" id="ak-mwdb-card">
                        <div class="ak-list-main">
                            <div class="ak-list-identity">
                                ${renderProviderLogo(SELF_HOSTED_META.mwdb, 'MWDB')}
                                <div class="ak-list-info">
                                    <div class="ak-list-title-line">
                                        <label for="mwdb-url" class="ak-list-name">MWDB</label>
                                        <span class="ak-sep">·</span>
                                        <span class="ak-list-cat">Self-Hosted</span>
                                    </div>
                                    <div class="ak-list-desc">Connect a self-hosted MWDB Core instance for malware sample lookup and TI Case Manager linking.</div>
                                </div>
                            </div>
                            <div class="ak-list-actions">
                                <span class="ak-status-indicator" data-state-indicator>
                                    <span class="ak-status-dot" aria-hidden="true"></span>
                                    <span data-state-text>Unconfigured</span>
                                </span>
                                <a href="https://mwdb.readthedocs.io/" target="_blank" rel="noopener noreferrer" class="ak-act-icon" title="MWDB Documentation" aria-label="MWDB Documentation">
                                    <span class="material-symbols-outlined" aria-hidden="true">open_in_new</span>
                                </a>
                            </div>
                        </div>
                        <div class="ak-row-editor ak-row-editor-inline">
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
                                            <span class="material-symbols-outlined" aria-hidden="true">visibility</span>
                                        </button>
                                    </div>
                                </div>
                            </div>
                            <div class="ak-inline-error" id="mwdb-config-error" hidden></div>
                        </div>
                    </div>
                </div>
            </div>
        `;
    }

    function renderAll() {
        const section = document.getElementById('settings-section-api');
        if (!section) return;

        const totalKeyProviders = STANDARD_PROVIDERS.length + 2;
        const orderedCaps = ['hash', 'domain', 'ip', 'url', 'infra', 'keyword', 'email', 'x-monitor'];

        section.innerHTML = `
            <div class="ak-hub-panel" id="ak-workbench">
                <header class="st-header">
                    <div class="st-header-title">
                        ${window.MantisNavIcons ? window.MantisNavIcons.renderHeaderIcon(window.MantisNavIcons.forSettings('api')) : '<span class="material-symbols-outlined page-header-icon" data-nav-icon-settings="api" aria-hidden="true">vpn_key</span>'}
                        <div>
                            <h3>API Keys &amp; Integrations</h3>
                            <p id="ak-summary-line">0 configured · ${BUILTIN_SOURCES.length} free keyless sources · ${totalKeyProviders} awaiting API key</p>
                        </div>
                    </div>
                    <div class="st-header-actions">
                        <button type="button" class="ai-btn ai-btn-ghost" id="btn-export-api-keys" title="Export configured keys as JSON">
                            <span class="material-symbols-outlined" aria-hidden="true">ios_share</span> Export
                        </button>
                        <button type="button" class="ai-btn ai-btn-ghost" id="btn-import-api-keys" title="Import keys from JSON backup">
                            <span class="material-symbols-outlined" aria-hidden="true">upload_file</span> Import
                        </button>
                        <input type="file" id="api-keys-import-file" accept=".json,application/json" hidden aria-label="Choose API keys backup JSON">
                    </div>
                </header>

                <div id="settings-user-key-banner"></div>

                <!-- Clean Single-Row Toolbar -->
                <div class="ak-toolbar-box">
                    <div class="ak-toolbar-left">
                        <div class="ak-search-wrap">
                            <span class="material-symbols-outlined api-search-icon" aria-hidden="true">search</span>
                            <input type="text" id="api-keys-search-input" class="ak-search-input" placeholder="Search providers..." autocomplete="off" aria-label="Filter API key providers">
                            <button type="button" id="api-keys-search-clear" class="api-search-clear-btn" title="Clear search" aria-label="Clear search" style="display:none;">
                                <span class="material-symbols-outlined" aria-hidden="true">close</span>
                            </button>
                        </div>
                        <select id="api-cap-filter-select" class="ak-cap-select" aria-label="Filter by capability">
                            <option value="all">All capabilities</option>
                            ${orderedCaps.map((c) => `<option value="${esc(c)}">${esc(CAP_LABELS[c])}</option>`).join('')}
                        </select>
                        <button type="button" id="ak-clear-filters" class="ak-clear-btn" style="display:none;">
                            <span class="material-symbols-outlined" aria-hidden="true">close</span> Clear filters
                        </button>
                    </div>
                    <div class="ak-status-filter" role="group" aria-label="Filter by status">
                        <button type="button" class="ak-status-btn active" data-status-filter="all">All Keys <span class="ak-status-count" id="api-count-all">${totalKeyProviders}</span></button>
                        <button type="button" class="ak-status-btn" data-status-filter="configured">Configured <span class="ak-status-count" id="api-count-configured">0</span></button>
                        <button type="button" class="ak-status-btn" data-status-filter="keyless">Free Keyless <span class="ak-status-count">${BUILTIN_SOURCES.length}</span></button>
                        <button type="button" class="ak-status-btn" data-status-filter="not-configured">Missing <span class="ak-status-count" id="api-count-not-configured">${totalKeyProviders}</span></button>
                        <button type="button" class="ak-status-btn" data-status-filter="unsaved">Unsaved <span class="ak-status-count" id="api-count-unsaved">0</span></button>
                    </div>
                </div>

                <div class="ak-results-bar">
                    <span id="ak-visible-count">Showing ${totalKeyProviders} of ${totalKeyProviders} configurable providers</span>
                </div>

                <!-- Distinct Spaced Neutral Provider Cards -->
                <div class="ak-cards-stack" id="ak-standard-grid">
                    ${STANDARD_PROVIDERS.map(renderStandardRow).join('')}
                    ${BUILTIN_SOURCES.map(renderKeylessRow).join('')}
                </div>

                <div class="ak-empty-state" id="api-keys-empty-state" style="display:none;">
                    <span class="material-symbols-outlined" aria-hidden="true">search</span>
                    <strong>No providers match your current filters</strong>
                    <p>Try clearing the search query or switching back to All Keys.</p>
                    <button type="button" class="ai-btn ai-btn-secondary" id="ak-empty-reset-btn">
                        <span class="material-symbols-outlined" aria-hidden="true">undo</span> Reset Filters
                    </button>
                </div>

                <!-- Filled by enterprise-settings.js -->
                <section id="ak-eti-section" aria-label="Enterprise Threat Intelligence"></section>

                ${renderEnterpriseSection()}

                <!-- Sticky Save & Configuration Bar -->
                <div class="api-save-bar ak-sticky-bar" id="ak-sticky-bar">
                    <div class="ak-sticky-left">
                        <span class="ai-state-chip neutral" id="ak-dirty-chip">
                            <span class="material-symbols-outlined" aria-hidden="true">check_circle</span> All changes saved
                        </span>
                        <span class="ak-storage-note" id="ak-storage-note">
                            <span class="material-symbols-outlined" aria-hidden="true">security</span>
                            <span id="ak-storage-text">Workstation mode: keys are stored locally on this device.</span>
                        </span>
                    </div>
                    <div class="api-save-actions ak-sticky-actions">
                        <span id="api-save-feedback" class="api-save-feedback" style="display:none;">
                            <span class="material-symbols-outlined" aria-hidden="true">check_circle</span> Saved
                        </span>
                        <button type="button" class="ai-btn ai-btn-ghost" id="btn-discard-api-keys" style="display:none;">
                            <span class="material-symbols-outlined" aria-hidden="true">undo</span> Discard
                        </button>
                        <button type="button" class="ai-btn ai-btn-primary" id="btn-save-settings">
                            <span class="material-symbols-outlined" aria-hidden="true">save</span> Save Settings
                        </button>
                    </div>
                </div>
            </div>
        `;
    }

    let savedSnapshot = new Map();
    let currentCapFilter = 'all';
    let currentStatusFilter = 'all';
    let currentQuery = '';
    let initialized = false;
    const MWDB_MASK = '********';
    let mwdbServerConfigured = false;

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
        statusChanged();
    }

    function isCardDirty(card) {
        for (const el of card.querySelectorAll('input')) {
            const k = controlKey(el);
            if (!savedSnapshot.has(k)) continue;
            if (savedSnapshot.get(k) !== readControlValue(el)) return true;
        }
        return false;
    }

    // ---- State of the provider keys, for every page that needs one ----
    // The server says which key a lookup uses and what a provider last said about it (/api/user/keys/status). The answer holds no values.
    let keyRows = {}, statusTimer = 0, statusRequest = 0;
    const keyId = (id) => String(id || '').replace(/-/g, '_');
    const browserKey = (id) => (localStorage.getItem(`ioc_${keyId(id)}_key`) || '').trim();
    async function refreshStatus() {
        if (!window.MantisAuth?.getUser()) return; // nobody is signed in
        const request = ++statusRequest, keys = {};
        for (const name of Object.keys(localStorage)) {
            const id = name.match(/^ioc_(\w+)_key$/)?.[1];
            if (id && browserKey(id)) keys[id] = browserKey(id);
        }
        try {
            const res = await fetch('/api/user/keys/status', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ keys }) });
            const answer = res.ok ? await res.json() : null;
            if (!answer?.keys || request !== statusRequest) return;
            keyRows = answer.keys;
            refreshAllCardVisuals({ refilter: true });
            document.dispatchEvent(new CustomEvent('mantis:key-status'));
        } catch (_) { /* the state of the last answer stays */ }
    }
    /** Asks again soon, once for several changes or lookups. */
    function statusChanged() {
        clearTimeout(statusTimer);
        statusTimer = setTimeout(refreshStatus, 1200);
    }
    const noteText = (note) => {
        const day = note ? new Date(note.at).toLocaleString() : '';
        return !note ? 'MANTIS has not verified this key.' : { rejected: `The provider did not accept this key on ${day}.`, no_permission: `The plan or the permissions of this key did not allow a request on ${day}.`,
            accepted: `The provider accepted this key on ${day}.` }[note.problem] || '';
    };
    /**
     * Which key a request would use. This is about the key only, not about what a provider offers.
     * browserOnly: the page sends only the key of this browser. server: the page knows about a server key itself.
     */
    function keyState(id, { browserOnly = false, server } = {}) {
        const row = keyRows[keyId(id)] || {}, own = browserKey(id), hasServer = server ?? row.server === true;
        const source = own ? 'browser' : row.account ? 'account' : hasServer ? 'server' : null;
        const known = row.source === source ? row : {};
        const status = !source ? (row.unreadable ? 'unreadable_key' : 'missing_key') : browserOnly && source !== 'browser' ? 'not_used_here' : known.status === 'missing_config' ? 'missing_config' : 'ready';
        const where = { browser: 'Uses the key in this browser.', account: 'Uses the key saved in your account.', server: 'Uses the API key of the server.' }[source];
        const text = { missing_key: 'API key required. Add it in Settings, API Keys.', unreadable_key: 'The key saved in your account cannot be read. Enter it again in Settings, API Keys.',
            not_used_here: `${source === 'account' ? 'A key is saved in your account' : 'The server has a key'}, but this feature uses only a key in this browser. Enter it in Settings, API Keys.`,
            missing_config: `${where} The server has no Censys organization ID (CENSYS_ORG_ID) for it, so some requests are not possible.` }[status] || `${where} ${noteText(known.note)}`;
        return { status, source, usable: status === 'ready' || status === 'missing_config', note: known.note || null, text };
    }

    /** The names of the keys that the server keeps for this account. The answer of /api/user/keys holds no values. */
    let accountKeys = new Set(), unreadableKeys = new Set(), teamServer = false;
    function setAccountKeys(data, isTeamServer) {
        accountKeys = new Set(Object.keys(data?.keys || {}));
        unreadableKeys = new Set(data?.unreadable || []);
        teamServer = isTeamServer === true;
        refreshAllCardVisuals({ refilter: true });
        refreshStatus();
    }
    /** Where the key of a card is. A key can be in this browser, in the account on the server, or in both. */
    function keyPlace(card) {
        const names = Array.from(card.querySelectorAll('input[id$="-key"]')).map((i) => i.id.replace(/-key$/, ''));
        const saved = names.filter((n) => accountKeys.has(n));
        if (card.dataset.saved === 'true') return teamServer && names.length && !saved.length && card.dataset.provider !== 'mwdb' ? 'browser' : 'ready';
        if (saved.length) return saved.every((n) => unreadableKeys.has(n)) ? 'unreadable' : 'account';
        return names.some((n) => keyState(n).source === 'server') ? 'server' : 'none';
    }
    /** A key can be there and still not work: the provider refused it, or the server lacks a setting. */
    function keyProblem(card) {
        const states = Array.from(card.querySelectorAll('input[id$="-key"]')).map((i) => keyState(i.id.replace(/-key$/, ''))).filter((s) => s.usable);
        const bad = states.find((s) => s.note?.problem === 'rejected') || states.find((s) => s.note?.problem === 'no_permission') || states.find((s) => s.status === 'missing_config');
        return bad && [bad.note?.problem === 'rejected' ? 'Key rejected' : bad.note?.problem === 'no_permission' ? 'Limited by plan' : 'Setup incomplete', 'is-dirty', bad.text];
    }
    const hasKey = (card) => ['ready', 'account', 'browser', 'server'].includes(keyPlace(card));
    const KEY_PLACES = {
        ready: ['Configured', 'is-ready', ''],
        server: ['Server key', 'is-ready', 'The administrator lets you use the key of the server'],
        account: ['Saved in account', 'is-ready', 'The server keeps this key for your account. This browser has no copy of it'],
        browser: ['Only in this browser', 'is-dirty', 'The key is not saved for your account. Enter it again to save it'],
        unreadable: ['Saved key unreadable', 'is-dirty', 'The server cannot decrypt the saved key. Enter it again']
    };

    function updateSingleCardVisual(card) {
        const textInputs = card.querySelectorAll('input:not([type="checkbox"]):not([type="radio"])');
        const hasLiveVal = Array.from(textInputs).some((i) => !!(i.value || '').trim());
        const isSaved = card.dataset.saved === 'true';
        const dirty = isCardDirty(card);
        const isOptional = card.dataset.provider === 'netapi';

        card.classList.toggle('has-key', isSaved);
        card.classList.toggle('is-dirty', dirty);

        const ind = card.querySelector('[data-state-indicator]');
        const stEl = card.querySelector('[data-state-text]');
        if (ind && stEl) {
            ind.title = '';
            if (dirty) {
                stEl.textContent = (isSaved && !hasLiveVal) ? 'Clearing…' : 'Unsaved';
                ind.className = 'ak-status-indicator is-dirty';
            } else if (keyPlace(card) !== 'none') {
                const place = keyPlace(card), [text, tone, title] = (hasKey(card) && keyProblem(card)) || KEY_PLACES[place];
                const input = card.querySelector('input[id$="-key"]');
                stEl.textContent = text;
                ind.className = `ak-status-indicator ${tone}`;
                const state = input && card.dataset.provider !== 'mwdb' ? keyState(input.id.replace(/-key$/, '')) : null;
                ind.title = !state || keyProblem(card) ? title : !title ? state.text : `${title}.${state.usable ? ` ${noteText(state.note)}` : ''}`;
            } else {
                stEl.textContent = isOptional ? 'Free tier' : 'Missing key';
                ind.className = 'ak-status-indicator';
            }
        }
        const toggleSpan = card.querySelector('[data-toggle-editor] span:not(.material-symbols-outlined)');
        const editor = card.querySelector('.ak-row-editor');
        if (toggleSpan && editor && editor.hidden) {
            toggleSpan.textContent = hasKey(card) ? 'Edit Key' : 'Add Key';
        }
    }

    function updateHubNavCounts(configured, total) {
        const apiBadge = document.getElementById('hub-count-api');
        if (apiBadge) apiBadge.textContent = `${configured}/${total}`;
        const ghBadge = document.getElementById('hub-count-github');
        const ghTa = document.getElementById('github-repos');
        if (ghBadge && ghTa) {
            const n = ghTa.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean).length;
            ghBadge.textContent = String(n);
        }
    }

    function updateCountersAndStickyBar() {
        const cards = Array.from(document.querySelectorAll('#settings-section-api .api-key-card'));
        const total = cards.length;
        let savedConfigured = 0;
        let dirtyCount = 0;
        cards.forEach((c) => {
            if (hasKey(c)) savedConfigured++;
            if (c.classList.contains('is-dirty')) dirtyCount++;
        });
        const savedMissing = total - savedConfigured;

        const setTxt = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = String(val); };
        setTxt('api-count-all', total);
        setTxt('api-count-configured', savedConfigured);
        setTxt('api-count-not-configured', savedMissing);
        setTxt('api-count-unsaved', dirtyCount);

        const sumEl = document.getElementById('ak-summary-line');
        if (sumEl) {
            sumEl.textContent = `${savedConfigured} configured · ${BUILTIN_SOURCES.length} free keyless sources · ${savedMissing} awaiting API key`;
        }
        updateHubNavCounts(savedConfigured, total);

        const dirtyChip = document.getElementById('ak-dirty-chip');
        const discardBtn = document.getElementById('btn-discard-api-keys');
        const saveBtn = document.getElementById('btn-save-settings');
        if (dirtyChip) {
            if (dirtyCount > 0) {
                dirtyChip.className = 'ai-state-chip modified';
                dirtyChip.innerHTML = `<span class="material-symbols-outlined" aria-hidden="true">edit_square</span> ${dirtyCount} unsaved change${dirtyCount === 1 ? '' : 's'}`;
            } else {
                dirtyChip.className = 'ai-state-chip neutral';
                dirtyChip.innerHTML = `<span class="material-symbols-outlined" aria-hidden="true">check_circle</span> All changes saved`;
            }
        }
        if (discardBtn) discardBtn.style.display = dirtyCount > 0 ? 'inline-flex' : 'none';
        if (saveBtn) {
            saveBtn.classList.toggle('is-dirty', dirtyCount > 0);
            saveBtn.innerHTML = dirtyCount > 0
                ? `<span class="material-symbols-outlined" aria-hidden="true">save</span> Save Changes (${dirtyCount})`
                : `<span class="material-symbols-outlined" aria-hidden="true">save</span> Save Settings`;
        }
    }

    function applyFilters() {
        const cards = Array.from(document.querySelectorAll('#settings-section-api .api-key-card'));
        const keylessRows = Array.from(document.querySelectorAll('#settings-section-api .ak-keyless-row'));
        const activeEl = document.activeElement;
        let visibleCount = 0;
        let visibleEnterprise = 0;

        if (currentStatusFilter === 'keyless') {
            cards.forEach((c) => { c.style.display = 'none'; });
            keylessRows.forEach((r) => {
                const prov = (r.dataset.provider || '').toLowerCase();
                const types = (r.dataset.types || '').toLowerCase();
                const matchesCap = currentCapFilter === 'all' || types.split(/\s+/).includes(currentCapFilter);
                const matchesQ = !currentQuery || prov.includes(currentQuery) || types.includes(currentQuery);
                const show = matchesCap && matchesQ;
                r.hidden = !show;
                if (show) visibleCount++;
            });
        } else {
            keylessRows.forEach((r) => { r.hidden = true; });
            cards.forEach((card) => {
                const isSaved = hasKey(card);
                const dirty = card.classList.contains('is-dirty');
                const provider = (card.dataset.provider || '').toLowerCase();
                const types = (card.dataset.types || '').toLowerCase();
                const text = (card.querySelector('.ak-list-name')?.textContent || '').toLowerCase() + ' ' + (card.querySelector('.ak-list-cat')?.textContent || '').toLowerCase();
                const containsFocus = Boolean(activeEl && card.contains(activeEl));

                let matchesStatus = true;
                if (currentStatusFilter === 'configured') matchesStatus = isSaved;
                else if (currentStatusFilter === 'not-configured') matchesStatus = !isSaved;
                else if (currentStatusFilter === 'unsaved') matchesStatus = dirty;

                const matchesCap = currentCapFilter === 'all' || types.split(/\s+/).includes(currentCapFilter);
                const matchesQ = !currentQuery || provider.includes(currentQuery) || types.includes(currentQuery) || text.includes(currentQuery);
                const show = containsFocus || (matchesStatus && matchesCap && matchesQ);
                card.style.display = show ? '' : 'none';
                if (show) {
                    visibleCount++;
                    if (card.closest('#ak-enterprise-section')) visibleEnterprise++;
                }
            });
        }

        // Commercial providers have their own credentials and are not part of the counters above.
        let visibleCommercial = 0;
        document.querySelectorAll('#ak-eti-section [data-eti-card]').forEach((card) => {
            const configured = card.dataset.configured === 'true', text = card.querySelector('.ak-list-name').textContent.toLowerCase();
            const show = card.contains(activeEl) || (currentStatusFilter === 'all' || currentStatusFilter === (configured ? 'configured' : 'not-configured'))
                && (currentCapFilter === 'all' || card.dataset.types.split(' ').includes(currentCapFilter)) && (!currentQuery || text.includes(currentQuery) || 'commercial'.includes(currentQuery));
            card.style.display = show ? '' : 'none';
            if (show) visibleCommercial++;
        });
        const etiSec = document.getElementById('ak-eti-section');
        if (etiSec) etiSec.style.display = visibleCommercial || !etiSec.querySelector('[data-eti-card]') && currentStatusFilter === 'all' && !currentQuery ? '' : 'none';

        const entSec = document.getElementById('ak-enterprise-section');
        if (entSec) entSec.style.display = (currentStatusFilter !== 'keyless' && visibleEnterprise > 0) ? '' : 'none';

        const emptyEl = document.getElementById('api-keys-empty-state');
        if (emptyEl) emptyEl.style.display = visibleCount + visibleCommercial === 0 ? 'flex' : 'none';

        const visEl = document.getElementById('ak-visible-count');
        if (visEl) {
            visEl.textContent = currentStatusFilter === 'keyless'
                ? `Showing ${visibleCount} of ${BUILTIN_SOURCES.length} free keyless sources`
                : `Showing ${visibleCount} of ${cards.length} configurable providers`;
        }

        const hasFilter = Boolean(currentQuery || currentCapFilter !== 'all' || currentStatusFilter !== 'all');
        const clearBtn = document.getElementById('ak-clear-filters');
        if (clearBtn) clearBtn.style.display = hasFilter ? 'inline-flex' : 'none';
    }

    function refreshAllCardVisuals(opts) {
        document.querySelectorAll('#settings-section-api .api-key-card').forEach(updateSingleCardVisual);
        updateCountersAndStickyBar();
        if (opts && opts.refilter) applyFilters();
    }

    function resetFilters() {
        currentQuery = '';
        currentCapFilter = 'all';
        currentStatusFilter = 'all';
        const searchInput = document.getElementById('api-keys-search-input');
        const searchClear = document.getElementById('api-keys-search-clear');
        const capSel = document.getElementById('api-cap-filter-select');
        if (searchInput) searchInput.value = '';
        if (searchClear) searchClear.style.display = 'none';
        if (capSel) capSel.value = 'all';
        document.querySelectorAll('#settings-section-api .ak-status-btn').forEach((b) => {
            b.classList.toggle('active', b.dataset.statusFilter === 'all');
        });
        applyFilters();
    }

    function syncMispSslWarning() {
        const chk = document.getElementById('misp-verify-ssl');
        const warn = document.getElementById('misp-ssl-warning');
        if (chk && warn) warn.hidden = Boolean(chk.checked);
    }

    function discardChanges() {
        allTrackedControls().forEach((el) => {
            const k = controlKey(el);
            if (!savedSnapshot.has(k)) return;
            const val = savedSnapshot.get(k);
            if (el.type === 'checkbox' || el.type === 'radio') el.checked = Boolean(val);
            else el.value = String(val || '');
        });
        const checkedX = document.querySelector('input[name="x-collector-provider"]:checked');
        if (checkedX) checkedX.dispatchEvent(new Event('change', { bubbles: true }));
        else document.getElementById('x-source-clear')?.click();
        syncMispSslWarning();
        const mwdbErr = document.getElementById('mwdb-config-error');
        if (mwdbErr) { mwdbErr.hidden = true; mwdbErr.textContent = ''; }
        refreshAllCardVisuals({ refilter: true });
    }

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
            captureSavedSnapshot();
        } catch (_) { /* ignore */ }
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
        const clearApiKey = rawKey === '';
        const apiKeyToSend = (rawKey && rawKey !== MWDB_MASK) ? rawKey : '';
        try {
            const res = await fetch('/api/ti/mwdb/config', {
                method: 'PUT',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url, api_key: apiKeyToSend, clear_api_key: clearApiKey }),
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
                textEl.textContent = `Team Server${user}: personal keys encrypted with AES-256-GCM.`;
            } else {
                textEl.textContent = 'Workstation mode: keys are stored locally on this device.';
            }
        } catch (_) { /* keep default */ }
    }

    function wireSettingsHubNav() {
        const hubNav = document.getElementById('settings-hub-nav');
        if (!hubNav) return;

        const syncActive = () => {
            const activePanel = document.querySelector('#settings-view .settings-panel.active');
            const activeSec = activePanel ? activePanel.getAttribute('data-settings-section-panel') : 'api';
            hubNav.querySelectorAll('.settings-hub-item').forEach((btn) => {
                btn.classList.toggle('active', btn.dataset.hubSection === activeSec);
            });
            // Sync AI provider label in hub nav if available
            const aiMeta = document.getElementById('hub-count-ai');
            const ovProv = document.getElementById('ai-ov-provider');
            if (aiMeta && ovProv && ovProv.textContent && ovProv.textContent !== 'Not configured') {
                aiMeta.textContent = ovProv.textContent.split('(')[0].trim();
            }
        };

        hubNav.querySelectorAll('.settings-hub-item').forEach((btn) => {
            btn.addEventListener('click', () => {
                const target = btn.dataset.hubSection;
                const sidebarBtn = document.querySelector(`.settings-nav-item[data-settings-section="${target}"]`);
                if (sidebarBtn) sidebarBtn.click();
                setTimeout(syncActive, 0);
            });
        });

        // Keep Hub nav synced when sidebar settings links are clicked
        document.querySelectorAll('.settings-nav-item[data-settings-section]').forEach((btn) => {
            btn.addEventListener('click', () => setTimeout(syncActive, 0));
        });

        // Observe panel class mutations so programmatic switches also update the Hub nav
        const settingsView = document.getElementById('settings-view');
        if (settingsView && typeof MutationObserver !== 'undefined') {
            new MutationObserver(syncActive).observe(settingsView, { attributes: true, subtree: true, attributeFilter: ['class'] });
        }
        setTimeout(syncActive, 100);
    }

    function bindInteractions() {
        if (initialized) return;
        initialized = true;

        const cards = Array.from(document.querySelectorAll('#settings-section-api .api-key-card'));
        const capSelect = document.getElementById('api-cap-filter-select');
        if (capSelect) {
            Array.from(capSelect.options).forEach((opt) => {
                if (opt.value === 'all') return;
                const count = cards.filter((c) => (c.dataset.types || '').toLowerCase().split(/\s+/).includes(opt.value)).length;
                opt.textContent = `${CAP_LABELS[opt.value] || opt.value} (${count})`;
            });
            capSelect.addEventListener('change', () => {
                currentCapFilter = (capSelect.value || 'all').toLowerCase();
                applyFilters();
            });
        }

        // Expand/collapse inline credential editor on Edit Key click
        document.querySelectorAll('#settings-section-api [data-toggle-editor]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const row = btn.closest('.ak-list-row');
                const editor = row && row.querySelector('.ak-row-editor');
                if (!editor) return;
                const willOpen = editor.hidden;
                editor.hidden = !willOpen;
                row.classList.toggle('is-open', willOpen);
                const span = btn.querySelector('span:not(.material-symbols-outlined)');
                const isSaved = row.dataset.saved === 'true';
                if (span) span.textContent = willOpen ? 'Close' : (isSaved ? 'Edit Key' : 'Add Key');
                if (willOpen) {
                    const inp = editor.querySelector('input:not([type="radio"]):not([type="checkbox"])');
                    if (inp) inp.focus();
                }
            });
        });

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

        document.querySelectorAll('#settings-section-api .btn-toggle-key-mask').forEach((btn) => {
            btn.addEventListener('click', (e) => {
                e.preventDefault();
                const input = btn.closest('.api-input-wrapper')?.querySelector('input');
                if (!input) return;
                const reveal = input.type === 'password';
                input.type = reveal ? 'text' : 'password';
                btn.setAttribute('aria-pressed', reveal ? 'true' : 'false');
                btn.title = reveal ? 'Hide key' : 'Show key';
                const icon = btn.querySelector('.material-symbols-outlined');
                if (icon) icon.textContent = reveal ? 'visibility_off' : 'visibility';
            });
        });

        document.getElementById('misp-verify-ssl')?.addEventListener('change', syncMispSslWarning);
        syncMispSslWarning();
        updateDeploymentStorageNotice();
        loadMwdbConfig();
    }

    renderAll();
    bindInteractions();

    window.MantisApiKeysUI = {
        captureSavedSnapshot,
        setAccountKeys,
        keyState,
        statusChanged,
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

function escapeHtml(str) {



    if (str === null || str === undefined) return '';



    return String(str)



        .replace(/&/g, '&amp;')



        .replace(/</g, '&lt;')



        .replace(/>/g, '&gt;')



        .replace(/"/g, '&quot;')



        .replace(/'/g, '&#039;');



}







const detectIocType = (value, hint) => {



    const h = String(hint || '').toLowerCase();



    if (['ip', 'domain', 'hash', 'url', 'email'].includes(h)) return h;



    const v = String(value || '').trim();



    if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$|^[a-f0-9]{96}$|^[a-f0-9]{128}$/i.test(v)) return 'hash';



    if (/^https?:\/\//i.test(v)) return 'url';



    if (/^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$/.test(v)) return 'ip';



    if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(v)) return 'domain';



    return 'keyword';



};







window.showNotification = showNotification;

function showNotification(message, tone = 'neutral') {
    const tones = { success: 'check', info: 'info', warning: 'warning', error: 'error', neutral: 'notifications' };
    const requested = typeof tone === 'string' ? tone.toLowerCase() : tone === true ? 'error' : 'neutral';
    const kind = Object.hasOwn(tones, requested) ? requested : 'neutral';
    let container = document.getElementById('notification-container');
    if (!container) {
        container = document.createElement('div');
        container.id = 'notification-container';
        document.body.appendChild(container);
    }
    const toast = document.createElement('div');
    toast.className = 'mantis-toast';
    toast.dataset.tone = kind;
    toast.setAttribute('role', kind === 'error' ? 'alert' : 'status');
    const glyph = document.createElement('span');
    glyph.className = 'material-symbols-outlined';
    glyph.setAttribute('aria-hidden', 'true');
    glyph.textContent = tones[kind];
    const label = document.createElement('span');
    label.textContent = String(message ?? '');
    toast.append(glyph, label);
    container.appendChild(toast);
    setTimeout(() => toast.remove(), kind === 'error' ? 6500 : 4000);
}







const API_BASE = window.location.protocol === 'file:' ? 'http://127.0.0.1:9999' : window.location.origin;







document.addEventListener('DOMContentLoaded', () => {



    let currentTab = 'auto'; // effective search type (auto|hash|domain|ip|url|keyword|infra)



    let activeIocTab = 'auto'; // pill tab bar selection (auto|hash|domain|ip|url|keyword)



    let currentResults = null;



    let activeKeywordType = 'all';



    let currentViewIsAuxiliary = false;







    const navItems = document.querySelectorAll('.nav-item');






    const inputField = document.getElementById('ioc-input');



    const tabTitle = document.getElementById('current-tab-title');



    const searchBtn = document.getElementById('btn-search');



    const resetBtn = document.getElementById('btn-reset');



    const resultsContainer = document.getElementById('results-container');
    resultsContainer.addEventListener('click', event => {
        const act = event.target.closest('[data-ioc-act]');
        if (act && !act.disabled) runIocAction(act.dataset.iocAct, act.closest('.result-block'), act);
    });



    const saveBtn = document.getElementById('btn-save');









    const KEYWORD_TYPE_OPTIONS = [



        ['all', 'Broad Keyword'],



        ['malware_family', 'Malware Family'],



        ['tag', 'Tag'],



        ['signature', 'Signature'],



        ['file_type', 'File Type'],



        ['filename', 'Filename'],



        ['domain', 'Domain Mention'],



        ['ip', 'IP Mention'],



        ['url', 'URL Mention'],



        ['hash', 'Hash Mention'],



        ['malshare_search', 'MalShare Search'],



        ['yara', 'YARA Rule'],



        ['sigma', 'Sigma Rule'],



        ['clamav', 'ClamAV Signature'],



        ['imphash', 'ImpHash'],



        ['tlsh', 'TLSH'],



        ['telfhash', 'telfhash'],



        ['gimphash', 'gimphash'],



        ['icon_dhash', 'Icon dHash'],



        ['cert_subject', 'Certificate Subject'],



        ['cert_issuer', 'Certificate Issuer'],



        ['cert_serial', 'Certificate Serial'],



        ['certificate', 'Certificate Mention'],



        ['otx_pulse', 'OTX Pulse'],



        ['threat_actor', 'Threat Actor'],



        ['campaign', 'Campaign'],



        ['tool', 'Tool / Project'],



        ['repository', 'GitHub Repository'],



        ['github_user', 'GitHub User'],



        ['github_org', 'GitHub Org'],



        ['cve', 'CVE'],



        ['triage_family', 'Triage Family'],



        ['triage_tag', 'Triage Tag'],



        ['triage_c2', 'Triage C2'],



        ['triage_botnet', 'Triage Botnet'],



        ['triage_wallet', 'Triage Wallet'],



        ['triage_domain', 'Triage Domain'],



        ['triage_ip', 'Triage IP'],



        ['triage_url', 'Triage URL'],



        ['triage_hash', 'Triage Hash'],



        ['ransomware_group', 'Ransomware Group'],



        ['ransomware_victim', 'Ransomware Victim'],



        ['ransomware_country', 'Ransomware Country'],



        ['ransomware_sector', 'Ransomware Sector']



    ];



    const isThreatActorTab = (tab) => tab === 'ta';
    const isSimilarityTab = (tab) => ['similarity-dashboard', 'similarity-entities', 'similarity-compare'].includes(tab);
    const RANSOMWARE_TABS = ['ransom-overview', 'ransom-victims', 'ransom-groups', 'ransom-trends', 'ransom-regions', 'ransom-notes', 'ransom-crypto'];
    const isRansomwareTab = (tab) => RANSOMWARE_TABS.includes(tab);

    // Modules with in-page tabs have one sidebar entry, highlighted on every tab.
    const navEntryFor = (tab) => {
        if (tab.startsWith('sigma-')) return 'sigma';
        if (isSimilarityTab(tab)) return 'similarity';
        if (isThreatActorTab(tab)) return 'threat-actor';
        if (tab === 'mwtools') return 'malware-tools';
        if (isRansomwareTab(tab)) return 'ransomware';
        return '';
    };

    const hideTgPane = () => {



        const el = document.getElementById('tg-pane');



        if (el) el.style.display = 'none';



    };



    const hideYaraPanes = () => {



        const el = document.getElementById('yara-pane');
        if (el) el.style.display = 'none';



    };



    const hideSigmaPane = () => {

        const el = document.getElementById('sigma-pane');

        if (el) el.style.display = 'none';

    };



    const hideSimilarityPane = () => {



        const el = document.getElementById('similarity-pane');



        if (el) el.style.display = 'none';



    };



    const hideMantisAiPane = () => {



        const el = document.getElementById('mantis-ai-pane');



        if (el) el.style.display = 'none';



    };



    const hidePocIndexPane = () => {



        const el = document.getElementById('poc-index-pane');



        if (el) el.style.display = 'none';
        for (const id of ['osv-malicious-pane', 'aof-intel-pane']) {
            const pane = document.getElementById(id);
            if (pane) pane.style.display = 'none';
        }



    };



    const hideRansomwareMonitorPane = () => {



        const el = document.getElementById('ransomware-monitor-pane');



        if (el) el.style.display = 'none';



    };



    const AUXILIARY_PANE_IDS = [



        'mantis-home-pane',



        'galaxy-pane',



        'yara-pane',



        'cti-pane',



        'tg-pane',



        'similarity-pane',



        'binary-lab-pane',
        'binary-reversing-pane',
        'malware-db-pane',



        'ransomware-monitor-pane',



        'todays-intel-pane',



        'x-monitor-pane',



        'breach-watcher-pane',
        'credential-stealer-pane',
        'diagram-draw-pane',
        'flowchart-draw-pane',
        'mindmap-draw-pane',
        'mermaid-draw-pane',
        'chart-creator-pane',
        'mapchart-draw-pane',
        'markdown-draw-pane',
        'sigma-pane',



        'mantis-ai-pane',



        'data-feeds-pane',
        'poc-index-pane',
        'aof-intel-pane',

        'osv-malicious-pane',



        'samples-downloader-pane',
        'vt-monitoring-pane',



        'history-pane',
        'infra-hunt-panel',
        'intel-reports-pane',
        'opendir-pane',
        'discord-c2-pane',
        'api-endpoints-pane',
        'hunting-library-pane',
        'ti-cases-pane',
        'exposure-monitor-pane',
        'aem-pane',
        'c2-hunting-catalog-pane'
    ];

    const hideAuxiliaryPanes = () => {
        hideSigmaPane();
        AUXILIARY_PANE_IDS.forEach(id => {
            const el = document.getElementById(id);
            if (el) {
                el.style.display = 'none';
                el.classList.remove('active');
            }
        });
        document.body.classList.remove('infra-hunt-mode');
        const infraPanel = document.getElementById('infra-hunt-panel');
        if (infraPanel) {
            infraPanel.style.display = 'none';
            infraPanel.classList.remove('active');
        }
        if (typeof window.syncInfraHuntVisibility === 'function') {
            window.syncInfraHuntVisibility();
        }
    };







    // Filters to apply when the next Knowledge Base page opens ('saved' restores the last ones).
    let knowledgeRoute = '';







    // Persist sidebar selection so refresh / direct navigation restores it.



    const saveNavState = (tab, sourceItem = null) => {



        try {



            // Map IOC sub-types back to the ioc-search nav identifier for session storage



            const _IOC_SAVE_TYPES = ['hash', 'domain', 'ip', 'url', 'keyword'];



            const navTab = _IOC_SAVE_TYPES.includes(tab) ? 'ioc-search' : tab;



            const state = { tab: navTab };



            sessionStorage.setItem('mantis_nav', JSON.stringify(state));



        } catch (e) { /* storage unavailable - fall back to default tab */ }



    };







    function restoreNavState() {



        let saved = null;



        try { saved = JSON.parse(sessionStorage.getItem('mantis_nav') || 'null'); } catch (e) { return; }



        if (!saved || !saved.tab || saved.tab === 'home') {



            if (typeof showHomePage === 'function') showHomePage();



            return;



        }



        let sel = null;



        if (['ta', 'mwtools', 'ktip-ta'].includes(saved.tab)) {
            knowledgeRoute = saved.tab === 'ktip-ta' ? 'kaspersky' : saved.cat || 'saved';
            sel = document.querySelector(`.nav-item[data-nav-entry][data-tab='${saved.tab === 'mwtools' ? 'mwtools' : 'ta'}']`);



        } else if (String(saved.tab).startsWith('yara-')) {
            // The YARA tabs share one sidebar entry.
            yaraPendingView = saved.tab;
            sel = document.querySelector(".nav-item[data-tab='yara-explorer']");
        } else {
            sel = document.querySelector(`.nav-item[data-tab='${saved.tab}']`);



        }



        if (sel) sel.click();



        else if (typeof showHomePage === 'function') showHomePage();



    }







    // ── Auto-Detect: classify an IOC-search input ─────────────────────────────
    // Mirrors the backend validators (intel_query.py: refang_value, get_hash_type,
    // normalize_ip/is_domain/normalize_url) so the tab the UI selects matches the
    // endpoint that will accept the value. Returns { type, value } where `value`
    // is the canonical form to send (defanged input is refanged first).
    const IOC_INFRA_FILTER_KEYS = new Set([
        'asn', 'port', 'org', 'country', 'city', 'isp', 'os', 'product', 'version',
        'service', 'tag', 'vuln', 'cloud.provider', 'ssl.jarm', 'ssl.cert.fingerprint',
        'cert.names', 'cert.fingerprint', 'cert.parsed.subject_dn', 'cert.parsed.issuer_dn',
        'cert.parsed.subject.common_name', 'http.title', 'http.headers', 'http.body',
        'http.favicon.hash', 'hostname', 'net', 'ip'
    ]);
    // Extensions that look like TLDs but are overwhelmingly file names in IOC work.
    // (.zip, .mov, .com, .py, .sh, .so, .pl, .md etc. are real TLDs and stay domains.)
    const IOC_FILE_EXTENSIONS = new Set([
        'exe', 'dll', 'sys', 'drv', 'ocx', 'scr', 'cpl', 'msi', 'msp', 'msix', 'appx',
        'bat', 'cmd', 'ps1', 'psm1', 'vbs', 'vbe', 'wsf', 'wsh', 'hta', 'lnk', 'js', 'jse',
        'jar', 'class', 'apk', 'elf', 'dylib', 'bin', 'dat', 'tmp', 'bak', 'log', 'txt',
        'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'rtf', 'pdf', 'csv', 'json', 'xml',
        'yml', 'yaml', 'ini', 'cfg', 'conf', 'php', 'asp', 'aspx', 'jsp', 'cgi', 'html',
        'htm', 'iso', 'img', 'rar', '7z', 'gz', 'tar', 'jpg', 'jpeg', 'png', 'gif', 'mp4'
    ]);

    function refangIocInput(value) {
        let text = String(value || '').trim();
        text = text.replace(/^hxxp(s?)(?=:\/\/|\[:\]\/\/)/i, (_m, s) => `http${s}`);
        text = text.replace(/\[:\]\/\//g, '://');
        text = text.replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}/gi, '.');
        return text.trim();
    }

    function isIpv4Literal(value) {
        return /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(value);
    }

    function isIpv6Literal(value) {
        if (!value.includes(':') || !/^[0-9a-f:.]+$/i.test(value)) return false;
        try {
            // WHATWG URL parsing validates IPv6 syntax (compression, embedded IPv4).
            return new URL(`http://[${value}]/`).hostname.startsWith('[');
        } catch {
            return false;
        }
    }

    function isDomainLiteral(value) {
        if (value.length > 253) return false;
        const labels = value.split('.');
        if (labels.length < 2) return false;
        if (!labels.every(l => /^(?!-)[a-z0-9-]{1,63}(?<!-)$/i.test(l))) return false;
        return /^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i.test(labels[labels.length - 1]);
    }

    function isKnownFileName(value) {
        const ext = value.split('.').pop().toLowerCase();
        return IOC_FILE_EXTENSIONS.has(ext);
    }

    function classifyIocInput(val) {
        const raw = refangIocInput(val);
        if (!raw) return { type: '', value: '' };

        // Hash: exact MD5 / SHA-1 / SHA-256 / SHA3-384 / SHA-512 lengths only.
        if (/^[a-f0-9]+$/i.test(raw) && [32, 40, 64, 96, 128].includes(raw.length)) {
            return { type: 'hash', value: raw };
        }

        // Explicit http(s) scheme: URL. Other schemes are rejected by the backend, so they fall through.
        if (/^https?:\/\//i.test(raw)) {
            return { type: 'url', value: raw };
        }

        // Infra-only syntax: ASN, CIDR, and "filter:value" queries.
        if (/^AS\d{1,10}$/i.test(raw)) return { type: 'infra', value: raw.toUpperCase() };
        const cidr = raw.match(/^(.+)\/(\d{1,3})$/);
        if (cidr) {
            const [, base, bits] = cidr;
            const maxBits = isIpv4Literal(base) ? 32 : (isIpv6Literal(base) ? 128 : -1);
            if (maxBits > 0 && Number(bits) <= maxBits) return { type: 'infra', value: raw };
        }
        if (isIpv6Literal(raw.replace(/^\[(.*)\]$/, '$1'))) {
            return { type: 'ip', value: raw.replace(/^\[(.*)\]$/, '$1') };
        }
        const filter = raw.match(/^([a-z][a-z0-9_.]*):(.+)$/i);
        if (filter && IOC_INFRA_FILTER_KEYS.has(filter[1].toLowerCase())) {
            return { type: 'infra', value: raw };
        }

        // IPv4, optionally with a port (the port is dropped, as the backend does).
        const ipPort = raw.match(/^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/);
        const ip4 = ipPort ? ipPort[1] : raw;
        if (isIpv4Literal(ip4)) return { type: 'ip', value: ip4 };

        // Domain (optionally with a port or trailing dot).
        const host = raw.replace(/\.$/, '').replace(/:\d{1,5}$/, '').toLowerCase();
        if (isDomainLiteral(host) && !isKnownFileName(host)) {
            return { type: 'domain', value: host };
        }

        // Scheme-less URL such as example.com/path?x=1 (backend needs a scheme).
        const schemeless = raw.match(/^([^\/\s?#]+)([\/?#]\S*)$/);
        if (schemeless) {
            const h = schemeless[1].replace(/:\d{1,5}$/, '').toLowerCase();
            if (isIpv4Literal(h) || (isDomainLiteral(h) && !isKnownFileName(h))) {
                return { type: 'url', value: `http://${raw}` };
            }
        }

        return { type: 'keyword', value: raw };
    }

    function detectIndicatorType(val) {
        return classifyIocInput(val).type;
    }

    // ── IOC Tab Bar: helper + click handler ──────────────────────────────────



    let lastDetectedType = null;







    function updateIocTabUI(detectedType = null) {



        document.querySelectorAll('.ioc-tab').forEach(btn => {



            const selected = btn.dataset.iocTab === activeIocTab;
            btn.classList.toggle('active', selected);
            btn.setAttribute('aria-pressed', String(selected));
        });
        const picker = document.getElementById('ioc-type-picker');
        const type = activeIocTab === 'auto' ? detectedType : activeIocTab;
        const label = ({ ip: 'IP', url: 'URL', hash: 'Hash', domain: 'Domain', keyword: 'Keyword' })[type];
        picker.querySelector('summary').setAttribute('aria-label', label ? `Search type: ${label}` : 'Search type');
        picker.hidden = !inputField.value.trim() || !label || currentTab === 'infra';
        if (picker.hidden) picker.open = false;
        document.getElementById('ioc-type-label').textContent = label || '';
        const IOC_PLACEHOLDERS = {



            auto: 'Enter any Hash, IP, Domain, URL, or Keyword...',



            hash: 'Enter MD5, SHA-1, SHA-256, SHA-512, or SHA3-384 hash...',



            domain: 'Enter domain (e.g. example.com)...',



            ip: 'Enter IPv4 or IPv6 address...',



            url: 'Enter full URL (e.g. https://example.com/path)...',



            keyword: 'Enter any keyword, tag, or indicator...',



            infra: 'Enter IP, CIDR, ASN, Domain, or filter (e.g. ssl.jarm:..., port:..., cloud.provider:..., vuln:...)...'



        };



        if (inputField) inputField.placeholder = IOC_PLACEHOLDERS[activeIocTab] || IOC_PLACEHOLDERS.auto;






    }







    function handleRealtimeAutoDetect({ fromInput = false } = {}) {



        if (currentTab === 'infra') return;
        const switchingToAuto = activeIocTab !== 'auto';
        if (switchingToAuto && !fromInput) return;
        activeIocTab = 'auto';



        const val = inputField ? inputField.value.trim() : '';







        const detected = val ? detectIndicatorType(val) : null;



        if (switchingToAuto || detected !== lastDetectedType) {



            lastDetectedType = detected;



            currentTab = detected || 'auto';



            updateIocTabUI(detected);



            renderSourceSelector();



        }



    }







    // Wire up IOC tab bar pill clicks (runs once, delegated from document)



    document.addEventListener('click', (evt) => {



        const iocPill = evt.target.closest('.ioc-tab');



        if (!iocPill) return;



        const newIocTab = iocPill.dataset.iocTab;



        if (!newIocTab) return;



        activeIocTab = newIocTab;
        const query = inputField.value.trim();
        lastDetectedType = newIocTab === 'auto' && query ? detectIndicatorType(query) : null;
        currentTab = lastDetectedType || newIocTab;
        updateIocTabUI(lastDetectedType);
        renderSourceSelector();
        currentViewIsAuxiliary = false;



    });







    // Helper: navigate to the IOC Search view with a specific type pill selected.



    // Used by pivot links, history re-lookup, mantisRunApprovedAction, etc.



    function switchToIocSearch(type = 'auto') {



        const IOC_TYPES = ['auto', 'hash', 'domain', 'ip', 'url', 'keyword', 'infra'];

        if (!type || !IOC_TYPES.includes(type)) type = 'auto';



        activeIocTab = type;



        // Make sure the ioc-search nav item is active



        setActiveNavigation('ioc-search');



        saveNavState('ioc-search');



        // Show standard search UI



        const contentHeader = document.querySelector('.content-header');



        if (contentHeader) contentHeader.style.display = 'flex';



        if (searchContainer) searchContainer.style.display = 'block';



        if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'block';



        if (resultsContainer) resultsContainer.style.display = 'block';



        if (headerActions) headerActions.style.display = 'flex';



        hideAuxiliaryPanes();



        let detected = null;

        if (type === 'auto') {

            const val = inputField ? inputField.value.trim() : '';

            detected = val ? detectIndicatorType(val) : null;

            lastDetectedType = detected;

            currentTab = detected || 'auto';

        } else {

            currentTab = type;

        }



        if (tabTitle) tabTitle.textContent = 'IOC Search';



        if (settingsView) settingsView.style.display = 'none';



        if (settingsBtn) settingsBtn.classList.remove('active');



        if (settingsFooter) settingsFooter.classList.remove('settings-expanded');



        settingsNavItems.forEach(item => item.classList.remove('active'));



        updateIocTabUI(detected);



        renderSourceSelector();



        syncSidebarRevealButton();



        currentViewIsAuxiliary = false;



    }







    const setActiveNavigation = (tab, sourceItem = null) => {



        navItems.forEach(n => n.classList.remove('active'));



        const entry = navEntryFor(tab);
        if (entry) {
            document.querySelector(`.nav-item[data-nav-entry="${entry}"]`)?.classList.add('active');
            return;
        }

        const _IOC_TYPES = ['hash', 'domain', 'ip', 'url', 'keyword'];



        if (_IOC_TYPES.includes(tab)) {



            const _iocNav = document.querySelector('.nav-item[data-tab="ioc-search"]');



            if (_iocNav) _iocNav.classList.add('active');



        } else {



            const activeNav = sourceItem || document.querySelector(`.nav-item[data-tab='${tab}']`);



            if (activeNav) activeNav.classList.add('active');



        }



    };







    // Sidebar Toggle



    const sidebar = document.getElementById('sidebar');



    const toggleSidebarBtn = document.getElementById('toggle-sidebar');



    const toggleSidebarRevealBtn = document.getElementById('toggle-sidebar-reveal');







    function syncSidebarRevealButton() {



        if (!toggleSidebarRevealBtn || !sidebar) return;



        const isCollapsed = sidebar.classList.contains('collapsed');



        const shouldReveal = currentTab !== 'home' && isCollapsed;



        toggleSidebarRevealBtn.style.display = shouldReveal ? 'block' : 'none';



        toggleSidebarRevealBtn.setAttribute('aria-expanded', String(!isCollapsed));



        toggleSidebarBtn?.setAttribute('aria-expanded', String(!isCollapsed));



        document.getElementById('m-home-sidebar-toggle')?.setAttribute('aria-expanded', String(!isCollapsed));



    }







    if (toggleSidebarBtn && toggleSidebarRevealBtn && sidebar) {



        toggleSidebarBtn.addEventListener('click', () => {



            sidebar.classList.add('collapsed');



            syncSidebarRevealButton();



        });







        toggleSidebarRevealBtn.addEventListener('click', () => {



            sidebar.classList.remove('collapsed');



            syncSidebarRevealButton();



        });



    }







    // Scroll observer retained for result lifecycle cleanup.



    const visibleResults = new Set();



    const activeSourceTabs = new Map();



    const scrollObserver = new IntersectionObserver((entries) => {



        entries.forEach(entry => {



            if (entry.isIntersecting) {



                visibleResults.add(entry.target.id);



            } else {



                visibleResults.delete(entry.target.id);



            }



        });



    }, {



        root: null,



        rootMargin: '-10% 0px -50% 0px',



        threshold: 0



    });







    // Settings



    const settingsBtn = document.getElementById('btn-settings');



    const settingsFooter = settingsBtn?.closest('.sidebar-footer');



    const settingsNavItems = document.querySelectorAll('.settings-nav-item');



    const settingsView = document.getElementById('settings-view');



    const searchContainer = document.querySelector('.search-container');



    const sourceSelectorPanel = document.getElementById('source-selector-panel');



    const headerActions = document.querySelector('.header-actions');



    const saveSettings = document.getElementById('btn-save-settings');







    const vtKeyInput = document.getElementById('vt-key');



    const abusechKeyInput = document.getElementById('abusech-key');



    const otxKeyInput = document.getElementById('otx-key');
    const readOtxKey = () => otxKeyInput?.value.trim() || (localStorage.getItem('ioc_otx_key') || '').trim();



    const triageKeyInput = document.getElementById('triage-key');



    const tipKeyInput = document.getElementById('tip-key');



    const rwliveKeyInput = document.getElementById('rwlive-key');






    const threatbookKeyInput = document.getElementById('threatbook-key');



    const silentpushKeyInput = document.getElementById('silentpush-key');



    const driftnetKeyInput = document.getElementById('driftnet-key');



    const fofaKeyInput = document.getElementById('fofa-key');

    const zoomeyeKeyInput = document.getElementById('zoomeye-key');



    const validinKeyInput = document.getElementById('validin-key');



    const pulsediveKeyInput = document.getElementById('pulsedive-key');



    const urlscanKeyInput = document.getElementById('urlscan-key');



    const haKeyInput = document.getElementById('ha-key');



    const malshareKeyInput = document.getElementById('malshare-key');



    const shodanKeyInput = document.getElementById('shodan-key');



    const censysKeyInput = document.getElementById('censys-key');

    const netlasKeyInput = document.getElementById('netlas-key');



    const etugenKeyInput = document.getElementById('etugen-key');



    const twitterKeyInput = document.getElementById('twitter-key');
    const xOfficialKeyInput = document.getElementById('x-official-key');
    const xProviderRadios = () => Array.from(document.querySelectorAll('input[name="x-collector-provider"]'));
    const xProviderValue = () => (xProviderRadios().find(r => r.checked)?.value || '');
    // Only the chosen source keeps an active key field; with nothing chosen both stay disabled.
    const syncXProviderFields = () => {
        const chosen = xProviderValue();
        const visibleSource = chosen || 'twitterapi';
        document.querySelectorAll('.x-source-field').forEach(field => {
            const isVisible = field.dataset.xSource === visibleSource;
            field.hidden = !isVisible;
            field.classList.toggle('is-inactive', false);
            const input = field.querySelector('input');
            if (input) input.disabled = false;
            const eye = field.querySelector('.btn-toggle-key-mask');
            if (eye) eye.hidden = false;
        });
        const clearBtn = document.getElementById('x-source-clear');
        if (clearBtn) clearBtn.hidden = !chosen;
    };



    const githubKeyInput = document.getElementById('github-key');



    const githubReposInput = document.getElementById('github-repos');



    const dnsdumpsterKeyInput = document.getElementById('dnsdumpster-key');



    const ransomlookKeyInput = document.getElementById('ransomlook-key');



    const leaklookupKeyInput = document.getElementById('leaklookup-key');



    const mispUrlInput = document.getElementById('misp-url');



    const mispKeyInput = document.getElementById('misp-key');



    const mispVerifySslInput = document.getElementById('misp-verify-ssl');







    const abuseipdbKeyInput = document.getElementById('abuseipdb-key');
    const threatclusterKeyInput = document.getElementById('threatcluster-key');
    const netapiKeyInput = document.getElementById('netapi-key');



    const greynoiseKeyInput = document.getElementById('greynoise-key');



    const leakixKeyInput = document.getElementById('leakix-key');



    const phishstatsKeyInput = document.getElementById('phishstats-key');

    const cveKeyInputs = ['nvd', 'vulncheck'].map(id => [document.getElementById(`${id}-key`), `ioc_${id}_key`]).filter(([input]) => input);







    // Keep this explicit so exports never include unrelated browser storage.
    const apiKeyFieldIds = {
        vt: 'vt-key', abuseipdb: 'abuseipdb-key', threatcluster: 'threatcluster-key', netapi: 'netapi-key', x_official: 'x-official-key', abusech: 'abusech-key',
        otx: 'otx-key', triage: 'triage-key', tip: 'tip-key',
        rwlive: 'rwlive-key', threatbook: 'threatbook-key',
        silentpush: 'silentpush-key', driftnet: 'driftnet-key', fofa: 'fofa-key',
        zoomeye: 'zoomeye-key', validin: 'validin-key', pulsedive: 'pulsedive-key',
        urlscan: 'urlscan-key', ha: 'ha-key',
        malshare: 'malshare-key', shodan: 'shodan-key', censys: 'censys-key',
        netlas: 'netlas-key', etugen: 'etugen-key', twitter: 'twitter-key',
        github: 'github-key', dnsdumpster: 'dnsdumpster-key',
        ransomlook: 'ransomlook-key', leaklookup: 'leaklookup-key',
        greynoise: 'greynoise-key', leakix: 'leakix-key',
        phishstats: 'phishstats-key', misp: 'misp-key', nvd: 'nvd-key', vulncheck: 'vulncheck-key'
    };

    const exportApiKeys = () => {
        const keys = {};
        for (const [provider, inputId] of Object.entries(apiKeyFieldIds)) {
            const input = document.getElementById(inputId);
            const value = (input ? input.value : localStorage.getItem(`ioc_${provider}_key`) || '').trim();
            if (value) keys[provider] = value;
        }
        if (!Object.keys(keys).length) {
            showNotification('No API keys to export.');
            return;
        }
        const backup = {
            format: 'mantis-api-keys', version: 1, exported_at: new Date().toISOString(),
            keys,
            connections: {
                misp_url: (mispUrlInput?.value || '').trim(),
                misp_verify_ssl: mispVerifySslInput?.checked !== false
            }
        };
        const doDownload = () => {
            const url = URL.createObjectURL(new Blob([JSON.stringify(backup, null, 2) + '\n'], { type: 'application/json' }));
            const link = document.createElement('a');
            link.href = url;
            link.download = `mantis-api-keys-${new Date().toISOString().slice(0, 10)}.json`;
            document.body.appendChild(link);
            link.click();
            link.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
            showNotification(`Exported ${Object.keys(keys).length} API keys.`);
        };
        if (window.mantisConfirm) {
            const note = window.MantisAuth?.isServerMode?.()
                ? 'This export contains plaintext credentials from your current browser session only (server-vault-only keys without a local browser copy and server-shared keys are not included). Store the file securely.'
                : 'This export contains plaintext API keys. Store the downloaded JSON file securely.';
            window.mantisConfirm({ title: 'Export Plaintext API Keys', message: note, confirmText: 'Export JSON', danger: true, icon: 'download' })
                .then(ok => { if (ok) doDownload(); });
        } else {
            doDownload();
        }
    };

    document.getElementById('btn-export-api-keys')?.addEventListener('click', exportApiKeys);
    const apiKeyImportFile = document.getElementById('api-keys-import-file');
    document.getElementById('btn-import-api-keys')?.addEventListener('click', () => apiKeyImportFile?.click());
    apiKeyImportFile?.addEventListener('change', async () => {
        const file = apiKeyImportFile.files?.[0];
        apiKeyImportFile.value = '';
        if (!file) return;
        try {
            if (file.size > 128 * 1024) throw new Error('API key backup is too large.');
            const backup = JSON.parse(await file.text());
            if (backup?.format !== 'mantis-api-keys' || backup.version !== 1 ||
                !backup.keys || typeof backup.keys !== 'object' || Array.isArray(backup.keys)) {
                throw new Error('Select a MANTIS API keys backup (version 1).');
            }
            const entries = Object.entries(backup.keys);
            if (!entries.length || entries.some(([provider, value]) =>
                !Object.hasOwn(apiKeyFieldIds, provider) || typeof value !== 'string' ||
                !value.trim() || value.length > 16384)) {
                throw new Error('Backup contains an invalid or unsupported API key.');
            }
            const connections = backup.connections || {};
            if (typeof connections !== 'object' || Array.isArray(connections) ||
                (connections.misp_url !== undefined && (typeof connections.misp_url !== 'string' || connections.misp_url.length > 2048)) ||
                (connections.misp_verify_ssl !== undefined && typeof connections.misp_verify_ssl !== 'boolean')) {
                throw new Error('Backup contains invalid connection settings.');
            }
            for (const [provider, value] of entries) {
                const key = value.trim();
                localStorage.setItem(`ioc_${provider}_key`, key);
                const input = document.getElementById(apiKeyFieldIds[provider]);
                if (input) input.value = key;
                if (window.MantisAuth?.savePersonalKey) {
                    await window.MantisAuth.savePersonalKey(provider, key);
                }
            }
            if (connections.misp_url) {
                const mispUrl = connections.misp_url.trim();
                localStorage.setItem('ioc_misp_url', mispUrl);
                if (mispUrlInput) mispUrlInput.value = mispUrl;
                if (window.MantisAuth?.savePersonalKey) {
                    await window.MantisAuth.savePersonalKey('misp_url', mispUrl);
                }
            }
            if (connections.misp_verify_ssl !== undefined) {
                localStorage.setItem('ioc_misp_verify_ssl', String(connections.misp_verify_ssl));
                if (mispVerifySslInput) mispVerifySslInput.checked = connections.misp_verify_ssl;
            }
            updateApiCardStates();
            window.MantisApiKeysUI?.captureSavedSnapshot?.();
            updateTipFeatureControls();
            renderSourceSelector();
            if (typeof updateTabLocks === 'function') updateTabLocks();
            showNotification(`Imported ${entries.length} API keys. Matching keys were updated.`);
        } catch (error) {
            showNotification(error.message || 'Could not import API keys.');
        }
    });

    // Load saved keys



    if (vtKeyInput) vtKeyInput.value = localStorage.getItem('ioc_vt_key') || '';



    if (abuseipdbKeyInput) abuseipdbKeyInput.value = localStorage.getItem('ioc_abuseipdb_key') || '';
    if (threatclusterKeyInput) threatclusterKeyInput.value = localStorage.getItem('ioc_threatcluster_key') || '';
    if (netapiKeyInput) netapiKeyInput.value = localStorage.getItem('ioc_netapi_key') || '';

    const testNetApiBtn = document.getElementById('btn-test-netapi');
    if (testNetApiBtn) {
        testNetApiBtn.addEventListener('click', async () => {
            const badge = document.getElementById('netapi-status-badge');
            const tok = (netapiKeyInput ? netapiKeyInput.value.trim() : '') || '';
            testNetApiBtn.disabled = true;
            if (badge) badge.textContent = 'Checking NetAPI connectivity & account tier…';
            try {
                const resp = await fetch(`${API_BASE}/api/netapi/status`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ api_key: tok }),
                });
const info = await resp.json();
                if (badge) { badge.style.color = ''; badge.innerHTML = window.IocNetApi.accessHtml(resp.ok ? { ...info, checked_at: new Date().toISOString() } : { error: info.detail }); }
            } catch (err) {
                if (badge) {
                    badge.style.color = '#f87171';
                    badge.textContent = `Connection check failed: ${err.message || err}`;
                }
            } finally {
                testNetApiBtn.disabled = false;
            }
        });
    }



    if (greynoiseKeyInput) greynoiseKeyInput.value = localStorage.getItem('ioc_greynoise_key') || '';



    if (leakixKeyInput) leakixKeyInput.value = localStorage.getItem('ioc_leakix_key') || '';



    if (phishstatsKeyInput) phishstatsKeyInput.value = localStorage.getItem('ioc_phishstats_key') || '';

    cveKeyInputs.forEach(([input, name]) => { input.value = localStorage.getItem(name) || ''; });



    if (abusechKeyInput) abusechKeyInput.value = localStorage.getItem('ioc_abusech_key') || '';



    if (otxKeyInput) otxKeyInput.value = localStorage.getItem('ioc_otx_key') || '';



    if (triageKeyInput) triageKeyInput.value = localStorage.getItem('ioc_triage_key') || '';



    if (tipKeyInput) tipKeyInput.value = localStorage.getItem('ioc_tip_key') || '';



    if (rwliveKeyInput) rwliveKeyInput.value = localStorage.getItem('ioc_rwlive_key') || '';






    if (threatbookKeyInput) threatbookKeyInput.value = localStorage.getItem('ioc_threatbook_key') || '';



    if (silentpushKeyInput) silentpushKeyInput.value = localStorage.getItem('ioc_silentpush_key') || '';



    if (driftnetKeyInput) driftnetKeyInput.value = localStorage.getItem('ioc_driftnet_key') || '';



    if (fofaKeyInput) fofaKeyInput.value = localStorage.getItem('ioc_fofa_key') || '';

    if (zoomeyeKeyInput) zoomeyeKeyInput.value = localStorage.getItem('ioc_zoomeye_key') || '';



    if (validinKeyInput) validinKeyInput.value = localStorage.getItem('ioc_validin_key') || '';



    if (pulsediveKeyInput) pulsediveKeyInput.value = localStorage.getItem('ioc_pulsedive_key') || '';



    if (urlscanKeyInput) urlscanKeyInput.value = localStorage.getItem('ioc_urlscan_key') || '';



    if (haKeyInput) haKeyInput.value = localStorage.getItem('ioc_ha_key') || '';



    if (malshareKeyInput) malshareKeyInput.value = localStorage.getItem('ioc_malshare_key') || '';



    if (shodanKeyInput) shodanKeyInput.value = localStorage.getItem('ioc_shodan_key') || '';



    if (censysKeyInput) censysKeyInput.value = localStorage.getItem('ioc_censys_key') || '';

    if (netlasKeyInput) netlasKeyInput.value = localStorage.getItem('ioc_netlas_key') || '';



    if (etugenKeyInput) etugenKeyInput.value = localStorage.getItem('ioc_etugen_key') || '';



    if (twitterKeyInput) twitterKeyInput.value = localStorage.getItem('ioc_twitter_key') || '';
    if (xOfficialKeyInput) xOfficialKeyInput.value = localStorage.getItem('ioc_x_official_key') || '';
    {
        const savedProvider = (localStorage.getItem('ioc_x_provider') || '').trim();
        xProviderRadios().forEach(r => { r.checked = r.value === savedProvider; });
        syncXProviderFields();
    }



    if (githubKeyInput) githubKeyInput.value = localStorage.getItem('ioc_github_key') || '';



    if (githubReposInput) githubReposInput.value = localStorage.getItem('ioc_github_repos') || 'mthcht/ThreatHunting-Keywords\nmthcht/ThreatIntel-Reports\nalexander-hanel/APTnotes-md\nblackorbird/APT_REPORT\nThreatLabz/ransomware_notes';



    if (dnsdumpsterKeyInput) dnsdumpsterKeyInput.value = localStorage.getItem('ioc_dnsdumpster_key') || '';



    if (ransomlookKeyInput) ransomlookKeyInput.value = localStorage.getItem('ioc_ransomlook_key') || '';



    if (leaklookupKeyInput) leaklookupKeyInput.value = localStorage.getItem('ioc_leaklookup_key') || '';



    if (mispUrlInput) mispUrlInput.value = localStorage.getItem('ioc_misp_url') || '';



    if (mispKeyInput) mispKeyInput.value = localStorage.getItem('ioc_misp_key') || '';



    if (mispVerifySslInput) mispVerifySslInput.checked = localStorage.getItem('ioc_misp_verify_ssl') !== 'false';







    // Blue-transparent highlight for API cards that have a key saved/typed.



    // Grey (default .form-group) is kept when the input is empty.



    const updateApiCardStates = (opts) => {
        if (window.MantisApiKeysUI) {
            if (opts && opts.fromInput) {
                window.MantisApiKeysUI.refreshAllCardVisuals({ refilter: false });
            } else {
                window.MantisApiKeysUI.captureSavedSnapshot();
            }
        }
        const reposBox = document.getElementById('github-repos-box');
        const reposInput = document.getElementById('github-repos');
        if (reposBox && reposInput) reposBox.classList.toggle('has-key', !!(reposInput.value || '').trim());
    };

    document.getElementById('github-repos')?.addEventListener('input', () => updateApiCardStates({ fromInput: true }));
    xProviderRadios().forEach(radio => radio.addEventListener('change', () => {
        syncXProviderFields();
        updateApiCardStates({ fromInput: true });
    }));
    [['twitter-key', 'twitterapi'], ['x-official-key', 'x_official']].forEach(([inputId, val]) => {
        document.getElementById(inputId)?.addEventListener('input', (e) => {
            if ((e.target.value || '').trim() && !xProviderValue()) {
                const r = xProviderRadios().find(rad => rad.value === val);
                if (r) { r.checked = true; syncXProviderFields(); }
            }
        });
    });
    document.getElementById('x-source-clear')?.addEventListener('click', () => {
        xProviderRadios().forEach(radio => { radio.checked = false; });
        syncXProviderFields();
        updateApiCardStates({ fromInput: true });
    });

    updateApiCardStates();

    const SETTINGS_TITLES = {
        ai: 'Settings - MANTIS AI',
        api: 'Settings - API Keys',
        github: 'Settings - GitHub Repositories',
        deployment: 'Settings - Deployment Mode',
        users: 'Settings - Users & Team Management',
        'analysis-tools': 'Settings - Analysis Tools'
    };



    let activeSettingsSection = 'ai';







    const showSettingsShell = () => {



        if (!currentViewIsAuxiliary) saveCurrentTabState();



        currentViewIsAuxiliary = true;







        document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));


















        if (settingsBtn) settingsBtn.classList.add('active');



        if (settingsFooter) settingsFooter.classList.add('settings-expanded');







        if (searchContainer) searchContainer.style.display = 'none';



        if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';



        if (resultsContainer) resultsContainer.style.display = 'none';



        if (headerActions) headerActions.style.display = 'none';
        const contentHeader = document.querySelector('.content-header');
        if (contentHeader) contentHeader.style.display = 'none';



        hideResultsNavigation();



        hideAuxiliaryPanes();



        if (settingsView) settingsView.style.display = 'block';



    };











    // Data Feeds catalog and cached exports
    let cachedFeedSources = [];
    let activeFeedFilter = 'all';
    let feedsSearchQuery = '';
    let feedDownloadPending = false;
    let feedStatusPolling = false;
    const selectedFeedDownloads = new Set();
    const pendingFeedToggles = new Set();
    const feedPane = document.getElementById('data-feeds-pane');
    const feedTable = document.getElementById('feed-manager-table-body');

    const DF_PREF_VIEW = 'mantis_df_view_mode';
    const DF_PREF_COLLAPSED = 'mantis_df_collapsed_providers';
    let dfViewMode = localStorage.getItem(DF_PREF_VIEW) === 'flat' ? 'flat' : 'grouped';
    let dfProviderFilter = '';
    let dfTypeFilter = '';
    let dfSortBy = 'name';
    let dfCollapsedProviders = new Set();
    try {
        const savedCollapsed = JSON.parse(localStorage.getItem(DF_PREF_COLLAPSED) || '[]');
        if (Array.isArray(savedCollapsed)) dfCollapsedProviders = new Set(savedCollapsed);
    } catch (_) { /* ignore malformed localStorage */ }
    let dfActiveDrawerFeedId = null;
    let dfActiveDrawerTab = 'overview';
    let dfOpenMenuEl = null;

    const feedTipHeaders = () => {
        const token = (localStorage.getItem('ioc_tip_key') || '').trim();
        return token ? { 'x-tip-key': token } : {};
    };

    const canDownloadFeed = feed => feed.status !== 'not-configured' && !feed.export_blocked && feed.record_count > 0;

    function resolveFeedProvider(feed) {
        const id = (feed.id || '').toLowerCase();
        const name = (feed.name || '').toLowerCase();
        const url = (feed.source_url || '').toLowerCase();
        if (feed.requires_tip_key || id.startsWith('kaspersky_') || name.includes('kaspersky')) {
            return { key: 'kaspersky', name: 'Kaspersky', icon: 'shield' };
        }
        if (id.startsWith('netapi_') || name.includes('netapi')) {
            return { key: 'netapi', name: 'NetAPI Nightwatch', icon: 'public' };
        }
        if (id.includes('threatfox') || name.includes('threatfox') || url.includes('threatfox.abuse.ch')) {
            return { key: 'threatfox', name: 'ThreatFox', icon: 'bug_report' };
        }
        if (id.includes('abuse.ch') || id.includes('abusech') || name.includes('abuse.ch') || url.includes('abuse.ch')) {
            return { key: 'abusech', name: 'Abuse.ch', icon: 'security' };
        }
        if (id.includes('botvrij') || name.includes('botvrij') || url.includes('botvrij.eu')) {
            return { key: 'botvrij', name: 'Botvrij.eu', icon: 'dns' };
        }
        if (id.includes('tweetfeed') || name.includes('tweetfeed') || url.includes('tweetfeed')) {
            return { key: 'tweetfeed', name: 'TweetFeed', icon: 'hub' };
        }
        if (id === 'offensive_ai_intel' || name.includes('aof intelligence')) {
            return { key: 'aof', name: 'AOF Intelligence', icon: 'security' };
        }
        if (id === 'offensive_agency' || name.includes('offensive.agency')) {
            return { key: 'offensive_agency', name: 'offensive.agency', icon: 'visibility' };
        }
        if (id.startsWith('threatbook_') || name.includes('threatbook')) {
            return { key: 'threatbook', name: 'ThreatBook', icon: 'shield' };
        }
        if (id === 'et_open' || name.includes('emerging threats')) {
            return { key: 'emerging_threats', name: 'Emerging Threats', icon: 'security' };
        }
        if (id === 'spamhaus' || name.includes('spamhaus')) {
            return { key: 'spamhaus', name: 'Spamhaus', icon: 'block' };
        }
        if (id === 'cins' || id === 'blocklist' || id === 'tor' || id === 'stevenblack' || id === 'destroylist' || id === 'c2intel') {
            const labelMap = {
                cins: 'CINS Army',
                blocklist: 'Blocklist.de',
                tor: 'Tor Project',
                stevenblack: 'StevenBlack',
                destroylist: 'Destroy.tools',
                c2intel: 'C2IntelFeeds',
            };
            return { key: id, name: labelMap[id] || feed.name || id, icon: 'language' };
        }
        // Derive host-based provider for other community/dynamic feeds
        try {
            if (/^https?:\/\//i.test(feed.source_url || '')) {
                const host = new URL(feed.source_url).hostname.replace(/^www\./, '');
                if (host && host !== 'raw.githubusercontent.com' && host !== 'github.com') {
                    return { key: 'host_' + host, name: host, icon: 'rss_feed' };
                }
            }
        } catch (_) { /* ignore */ }
        const prefix = (feed.name || '').split(/[—–-]/)[0].trim();
        if (prefix && prefix.length <= 28) {
            return { key: 'prov_' + prefix.toLowerCase().replace(/[^a-z0-9]+/g, '_'), name: prefix, icon: 'rss_feed' };
        }
        return { key: 'community_other', name: 'Other Community Feeds', icon: 'rss_feed' };
    }

    function getFeedOperationalStatus(feed) {
        const locked = feed.status === 'not-configured';
        const stage = feed.enabled && { downloading: 'Downloading…', processing: 'Processing…' }[feed.sync_stage];
        if (stage) {
            return { key: 'syncing', label: stage, cls: 'st-syncing', attention: false, detail: 'Synchronization currently in progress.', rank: 2 };
        }
        if (feed.disabled_kind === 'discontinued') {
            return { key: 'discontinued', label: 'Discontinued', cls: 'st-neutral', attention: false, detail: feed.disabled_reason || 'Discontinued by publisher.', rank: 6 };
        }
        if (feed.disabled_reason || feed.disabled_kind === 'unavailable') {
            return { key: 'unavailable', label: 'Unavailable', cls: 'st-neutral', attention: true, detail: feed.disabled_reason || 'Feed currently unavailable from upstream.', rank: 4 };
        }
        if (locked) {
            return { key: 'unavailable', label: 'Key required', cls: 'st-neutral', attention: true, detail: 'Add a Kaspersky TIP token in API Keys settings to enable synchronization.', rank: 4 };
        }
        if (feed.problem || feed.status === 'failed' || feed.status === 'error') {
            const labelMap = { empty: 'Empty list', format: 'Format error', shrunk: 'Shrunk list', connection: 'Failed' };
            const detail = feed.problem_text || feed.error || 'Last synchronization attempt failed.';
            return { key: 'failed', label: labelMap[feed.problem] || 'Failed', cls: 'st-failed', attention: true, detail, rank: 0 };
        }
        if (feed.is_stale && feed.last_success) {
            return { key: 'stale', label: 'Stale', cls: 'st-stale', attention: true, detail: 'Cached data exceeds expected refresh cadence.', rank: 1 };
        }
        if (feed.last_success) {
            return { key: 'synced', label: 'Synced', cls: 'st-synced', attention: false, detail: 'Cached records are up to date.', rank: 3 };
        }
        return { key: 'not_synced', label: 'Not synced', cls: 'st-neutral', attention: false, detail: feed.enabled ? 'Waiting for initial synchronization.' : 'Feed is disabled and has no cached records.', rank: 5 };
    }

    function formatFeedSyncShort(isoStr) {
        if (!isoStr) return '—';
        const parsed = Date.parse(isoStr.endsWith('Z') ? isoStr : isoStr + 'Z');
        if (!Number.isNaN(parsed)) {
            const diffSec = Math.max(0, Math.floor((Date.now() - parsed) / 1000));
            if (diffSec < 60) return 'Just now';
            if (diffSec < 3600) return Math.floor(diffSec / 60) + 'm ago';
            if (diffSec < 86400) return Math.floor(diffSec / 3600) + 'h ago';
            if (diffSec < 86400 * 30) return Math.floor(diffSec / 86400) + 'd ago';
        }
        return isoStr.slice(0, 10);
    }

    function populateFeedFacetSelects() {
        const provSel = document.getElementById('df-provider-filter');
        const typeSel = document.getElementById('df-type-filter');
        if (provSel) {
            const provMap = new Map();
            for (const feed of cachedFeedSources) {
                const p = resolveFeedProvider(feed);
                provMap.set(p.key, { name: p.name, count: (provMap.get(p.key)?.count || 0) + 1 });
            }
            const sortedProvs = [...provMap.entries()].sort((a, b) => a[1].name.localeCompare(b[1].name));
            const cur = dfProviderFilter;
            provSel.innerHTML = '<option value="">All providers (' + sortedProvs.length + ')</option>'
                + sortedProvs.map(([k, v]) => `<option value="${escapeHtml(k)}">${escapeHtml(v.name)} (${v.count})</option>`).join('');
            provSel.value = provMap.has(cur) ? cur : '';
            dfProviderFilter = provSel.value;
        }
        if (typeSel) {
            const types = new Set();
            for (const feed of cachedFeedSources) {
                (feed.indicator_type || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean).forEach(t => types.add(t));
            }
            const sortedTypes = [...types].sort();
            const curT = dfTypeFilter;
            typeSel.innerHTML = '<option value="">All types</option>'
                + sortedTypes.map(t => `<option value="${escapeHtml(t)}">${escapeHtml(t.toUpperCase())}</option>`).join('');
            typeSel.value = types.has(curT) ? curT : '';
            dfTypeFilter = typeSel.value;
        }
    }

    function getFilteredFeeds() {
        const list = cachedFeedSources.filter(feed => {
            const st = getFeedOperationalStatus(feed);
            if (activeFeedFilter === 'active' && !feed.enabled) return false;
            if (activeFeedFilter === 'inactive' && feed.enabled) return false;
            if (activeFeedFilter === 'attention' && !st.attention) return false;
            if (activeFeedFilter === 'builtin' && feed.is_dynamic) return false;
            if (activeFeedFilter === 'dynamic' && !feed.is_dynamic) return false;
            if (dfProviderFilter && resolveFeedProvider(feed).key !== dfProviderFilter) return false;
            if (dfTypeFilter) {
                const types = (feed.indicator_type || '').toLowerCase().split(',').map(s => s.trim());
                if (!types.includes(dfTypeFilter)) return false;
            }
            if (!feedsSearchQuery) return true;
            const prov = resolveFeedProvider(feed);
            return [feed.name, feed.id, feed.description, feed.indicator_type, feed.source_url, prov.name, st.label].some(
                value => (value || '').toLowerCase().includes(feedsSearchQuery)
            );
        });
        const sorted = [...list];
        sorted.sort((a, b) => {
            if (dfSortBy === 'provider') {
                const pa = resolveFeedProvider(a).name;
                const pb = resolveFeedProvider(b).name;
                return pa.localeCompare(pb) || (a.name || a.id).localeCompare(b.name || b.id);
            }
            if (dfSortBy === 'records') {
                return (Number(b.record_count || 0) - Number(a.record_count || 0)) || (a.name || a.id).localeCompare(b.name || b.id);
            }
            if (dfSortBy === 'synced') {
                const sa = a.last_success || '';
                const sb = b.last_success || '';
                return sb.localeCompare(sa) || (a.name || a.id).localeCompare(b.name || b.id);
            }
            if (dfSortBy === 'status') {
                return (getFeedOperationalStatus(a).rank - getFeedOperationalStatus(b).rank) || (a.name || a.id).localeCompare(b.name || b.id);
            }
            return (a.name || a.id).localeCompare(b.name || b.id);
        });
        return sorted;
    }

    function updateFeedCounts(filtered) {
        const counts = {
            all: cachedFeedSources.length,
            active: cachedFeedSources.filter(feed => feed.enabled).length,
            builtin: cachedFeedSources.filter(feed => !feed.is_dynamic).length,
            attention: cachedFeedSources.filter(feed => getFeedOperationalStatus(feed).attention).length,
        };
        counts.inactive = counts.all - counts.active;
        counts.dynamic = counts.all - counts.builtin;
        for (const [key, value] of Object.entries(counts)) {
            const el = document.getElementById('count-feeds-' + key);
            if (el) el.textContent = value.toLocaleString();
        }
        document.getElementById('df-source-total').textContent = counts.all.toLocaleString();
        document.getElementById('feeds-active-badge').textContent = counts.active.toLocaleString();
        document.getElementById('df-record-total').textContent = cachedFeedSources
            .reduce((sum, feed) => sum + Number(feed.record_count || 0), 0).toLocaleString();
        const uniqEl = document.getElementById('df-unique-total');
        if (uniqEl && typeof window._dfUniqueIndicators === 'number') {
            uniqEl.textContent = window._dfUniqueIndicators.toLocaleString();
        }
        const attEl = document.getElementById('df-attention-total');
        const attBtn = document.getElementById('df-attention-metric');
        if (attEl) attEl.textContent = counts.attention.toLocaleString();
        if (attBtn) {
            attBtn.classList.toggle('has-attention', counts.attention > 0);
            attBtn.classList.toggle('active', activeFeedFilter === 'attention');
        }
        const isAdmin = window.MantisAuth?.isAdmin ? window.MantisAuth.isAdmin() : true;
        const syncBtn = document.getElementById('btn-sync-catalog');
        if (syncBtn) { syncBtn.disabled = !isAdmin; syncBtn.title = isAdmin ? 'Sync feed directory' : 'Administrator role required in Team Server mode'; }
        const selAllBtn = document.getElementById('btn-feeds-select-all');
        const deselAllBtn = document.getElementById('btn-feeds-deselect-all');
        if (selAllBtn) selAllBtn.disabled = !isAdmin;
        if (deselAllBtn) deselAllBtn.disabled = !isAdmin;

        const selected = selectedFeedDownloads.size;
        document.getElementById('feeds-showing-count').textContent =
            'Showing ' + filtered.length + ' of ' + counts.all + ' feeds';

        const bulkBar = document.getElementById('df-bulk-bar');
        const bulkCount = document.getElementById('df-bulk-count');
        if (bulkBar) bulkBar.hidden = selected === 0;
        if (bulkCount) bulkCount.textContent = selected + (selected === 1 ? ' feed selected' : ' feeds selected');
        const clearBtn = document.getElementById('df-clear-selection');
        if (clearBtn) clearBtn.hidden = !selected;

        const visible = filtered.filter(canDownloadFeed);
        const checked = visible.filter(feed => selectedFeedDownloads.has(feed.id)).length;
        const selectVisible = document.getElementById('df-select-visible');
        selectVisible.disabled = !visible.length;
        selectVisible.checked = !!visible.length && checked === visible.length;
        selectVisible.indeterminate = checked > 0 && checked < visible.length;
        const download = document.getElementById('btn-feeds-download');
        download.disabled = feedDownloadPending || !selected;
        download.innerHTML = '<span class="material-symbols-outlined" aria-hidden="true">download</span> Download selected CSV'
            + (selected ? ' (' + selected + ')' : '');

        // View mode button states
        document.getElementById('df-view-grouped')?.classList.toggle('active', dfViewMode === 'grouped');
        document.getElementById('df-view-grouped')?.setAttribute('aria-pressed', String(dfViewMode === 'grouped'));
        document.getElementById('df-view-flat')?.classList.toggle('active', dfViewMode === 'flat');
        document.getElementById('df-view-flat')?.setAttribute('aria-pressed', String(dfViewMode === 'flat'));
        const grpActions = document.getElementById('df-group-actions');
        if (grpActions) grpActions.style.display = dfViewMode === 'grouped' ? 'inline-flex' : 'none';
    }

    function closeFeedOverflowMenu() {
        if (dfOpenMenuEl) {
            dfOpenMenuEl.remove();
            dfOpenMenuEl = null;
        }
    }

    function renderFeedRowHtml(feed, isAdmin, showProviderChip) {
        const id = escapeHtml(feed.id);
        const name = escapeHtml(feed.name || feed.id);
        const prov = resolveFeedProvider(feed);
        const st = getFeedOperationalStatus(feed);
        const locked = feed.status === 'not-configured';
        const downloadable = canDownloadFeed(feed);
        const pending = pendingFeedToggles.has(feed.id);
        const selected = selectedFeedDownloads.has(feed.id);
        const hasRecords = Number(feed.record_count || 0) > 0 || !!feed.last_success;
        const countLabel = hasRecords ? Number(feed.record_count || 0).toLocaleString() : '—';
        const fullSyncTitle = feed.last_success
            ? 'Last synced: ' + feed.last_success.replace('T', ' ') + ' UTC' + (feed.last_attempt && feed.last_attempt !== feed.last_success ? '\nLast attempt: ' + feed.last_attempt.replace('T', ' ') + ' UTC' : '')
            : (feed.last_attempt ? 'Last attempt: ' + feed.last_attempt.replace('T', ' ') + ' UTC (no successful sync)' : 'Never synchronized');
        const syncShort = formatFeedSyncShort(feed.last_success);
        const types = (feed.indicator_type || '').split(',').map(s => s.trim().toUpperCase()).filter(Boolean);
        const typeHtml = types.length
            ? '<div class="df-type-pills">' + types.slice(0, 3).map(t => '<span class="df-type-pill">' + escapeHtml(t) + '</span>').join('') + (types.length > 3 ? '<span class="df-type-pill">+' + (types.length - 3) + '</span>' : '') + '</div>'
            : '<span class="df-type-pill">—</span>';
        const shortDesc = locked ? 'Requires Kaspersky TIP token in API Keys settings.' : (feed.description || '');
        const isRestricted = feed.export_blocked || feed.license_status === 'restricted';
        const restrictBadge = isRestricted
            ? ' <span class="material-symbols-outlined df-restrict-icon" title="Redistribution or export restricted — see Source & Licensing" aria-label="Restricted source">lock</span>'
            : '';
        const statusDot = st.key === 'syncing'
            ? '<span class="material-symbols-outlined mantis-spin" style="font-size:13px;" aria-hidden="true">progress_activity</span>'
            : '<span class="df-status-dot" aria-hidden="true"></span>';
        const statusHtml = '<span class="df-status-pill ' + st.cls + '" title="' + escapeHtml(st.detail) + '">' + statusDot + escapeHtml(st.label) + '</span>';
        const isOffensiveAI = feed.id === 'offensive_ai_intel';
        const canRefresh = isAdmin && feed.enabled && !locked && !feed.requires_tip_key;

        return '<tr class="df-feed-row' + (selected ? ' df-selected' : '') + '" data-df-row-id="' + id + '">'
            + '<td class="df-cell-check"><input type="checkbox" data-df-select="' + id + '" aria-label="Select ' + name + '"'
            + (selected ? ' checked' : '') + (!downloadable ? ' disabled' : '') + '></td>'
            + '<td class="df-cell-feed"><div class="df-feed-identity">'
            + '<div class="df-feed-title-row">'
            + '<button type="button" class="df-feed-name-btn" data-df-open-drawer="' + id + '">' + name + '</button>'
            + (showProviderChip ? '<span class="df-feed-prov-tag">' + escapeHtml(prov.name) + '</span>' : '')
            + restrictBadge
            + '</div>'
            + (shortDesc ? '<div class="df-description" title="' + escapeHtml(shortDesc) + '">' + escapeHtml(shortDesc) + '</div>' : '')
            + '</div></td>'
            + '<td class="df-cell-type">' + typeHtml + '</td>'
            + '<td class="df-cell-count">' + countLabel + '</td>'
            + '<td class="df-cell-sync" title="' + escapeHtml(fullSyncTitle) + '">' + escapeHtml(syncShort) + '</td>'
            + '<td class="df-cell-status">' + statusHtml + '</td>'
            + '<td class="df-cell-enabled"><label class="toggle-switch"><input class="feed-toggle-checkbox" type="checkbox" data-feed-id="' + id
            + '" aria-label="Enable ' + name + '"' + (feed.enabled ? ' checked' : '') + (locked || pending || !isAdmin ? ' disabled' : '')
            + '><span class="toggle-slider"></span></label></td>'
            + '<td class="df-cell-actions"><div class="df-row-actions">'
            + '<button type="button" class="df-row-act-btn" data-df-download="' + id + '" aria-label="Download ' + name + ' CSV" title="' + (downloadable ? 'Download CSV' : (feed.export_blocked ? 'Export restricted' : 'No cached records to download')) + '"' + (!downloadable || feedDownloadPending ? ' disabled' : '') + '><span class="material-symbols-outlined" aria-hidden="true">download</span></button>'
            + (canRefresh ? '<button type="button" class="df-row-act-btn" ' + (isOffensiveAI ? 'data-oai-refresh' : 'data-df-refresh="' + id + '"') + ' aria-label="Refresh ' + name + '" title="Refresh feed now"><span class="material-symbols-outlined" aria-hidden="true">refresh</span></button>' : '')
            + '<button type="button" class="df-row-act-btn" data-df-menu="' + id + '" aria-label="More actions for ' + name + '" title="More actions"><span class="material-symbols-outlined" aria-hidden="true">more_vert</span></button>'
            + '</div></td></tr>';
    }

    function renderFeedTable() {
        if (!feedTable) return;
        closeFeedOverflowMenu();
        populateFeedFacetSelects();
        const filtered = getFilteredFeeds();
        updateFeedCounts(filtered);
        const isAdmin = window.MantisAuth?.isAdmin ? window.MantisAuth.isAdmin() : true;

        if (!filtered.length) {
            feedTable.innerHTML = '<tr><td class="df-empty" colspan="8">No feeds match the current search or filters.</td></tr>';
            return;
        }

        if (dfViewMode === 'flat') {
            feedTable.innerHTML = filtered.map(feed => renderFeedRowHtml(feed, isAdmin, true)).join('');
        } else {
            const groups = new Map();
            for (const feed of filtered) {
                const prov = resolveFeedProvider(feed);
                if (!groups.has(prov.key)) groups.set(prov.key, { prov, feeds: [] });
                groups.get(prov.key).feeds.push(feed);
            }
            const sortedGroups = [...groups.values()].sort((a, b) => a.prov.name.localeCompare(b.prov.name));
            const forceExpand = !!feedsSearchQuery || !!dfProviderFilter;
            feedTable.innerHTML = sortedGroups.map(({ prov, feeds }) => {
                const collapsed = !forceExpand && dfCollapsedProviders.has(prov.key);
                let syncedCnt = 0, warnCnt = 0, errCnt = 0, recSum = 0;
                for (const f of feeds) {
                    const st = getFeedOperationalStatus(f);
                    if (st.key === 'synced') syncedCnt++;
                    else if (st.key === 'failed') errCnt++;
                    else if (st.attention) warnCnt++;
                    recSum += Number(f.record_count || 0);
                }
                const summaryParts = [];
                if (syncedCnt) summaryParts.push(`<span class="df-group-stat ok">${syncedCnt} synced</span>`);
                if (warnCnt) summaryParts.push(`<span class="df-group-stat warn">${warnCnt} attention</span>`);
                if (errCnt) summaryParts.push(`<span class="df-group-stat err">${errCnt} failed</span>`);
                if (recSum) summaryParts.push(`<span class="df-group-stat">${recSum.toLocaleString()} rows</span>`);
                const headerRow = `<tr class="df-group-row" data-df-group-toggle="${escapeHtml(prov.key)}" tabindex="0" role="button" aria-expanded="${String(!collapsed)}">`
                    + `<td colspan="8"><div class="df-group-inner">`
                    + `<div class="df-group-left">`
                    + `<span class="material-symbols-outlined df-group-chevron" aria-hidden="true">${collapsed ? 'chevron_right' : 'keyboard_arrow_down'}</span>`
                    + `<span class="df-prov-badge" aria-hidden="true"><span class="material-symbols-outlined">${escapeHtml(prov.icon)}</span></span>`
                    + `<span class="df-group-name">${escapeHtml(prov.name)}</span>`
                    + `<span class="df-group-count">${feeds.length}</span>`
                    + `</div>`
                    + `<div class="df-group-right">${summaryParts.join('')}</div>`
                    + `</div></td></tr>`;
                if (collapsed) return headerRow;
                return headerRow + feeds.map(feed => renderFeedRowHtml(feed, isAdmin, false)).join('');
            }).join('');
        }
    }

    function openFeedOverflowMenu(feedId, anchorBtn) {
        closeFeedOverflowMenu();
        const feed = cachedFeedSources.find(f => f.id === feedId);
        if (!feed) return;
        const isAdmin = window.MantisAuth?.isAdmin ? window.MantisAuth.isAdmin() : true;
        const locked = feed.status === 'not-configured';
        const downloadable = canDownloadFeed(feed);
        const sourceUrl = /^https?:\/\//i.test(feed.source_url || '') ? feed.source_url : '';
        const isOffensiveAI = feed.id === 'offensive_ai_intel';
        const menu = document.createElement('div');
        menu.className = 'df-overflow-menu';
        menu.setAttribute('role', 'menu');
        menu.innerHTML = `
            <button type="button" class="df-overflow-item" role="menuitem" data-menu-act="details"><span class="material-symbols-outlined" aria-hidden="true">info</span> View feed details</button>
            <button type="button" class="df-overflow-item" role="menuitem" data-menu-act="indicators"><span class="material-symbols-outlined" aria-hidden="true">search</span> Browse local indicators</button>
            <button type="button" class="df-overflow-item" role="menuitem" data-menu-act="csv" ${!downloadable || feedDownloadPending ? 'disabled' : ''}><span class="material-symbols-outlined" aria-hidden="true">download</span> Download CSV</button>
            ${isOffensiveAI ? `<button type="button" class="df-overflow-item" role="menuitem" data-menu-act="oai-json" ${!downloadable ? 'disabled' : ''}><span class="material-symbols-outlined" aria-hidden="true">code</span> Download JSON</button>` : ''}
            ${isAdmin && feed.enabled && !locked && !feed.requires_tip_key ? `<button type="button" class="df-overflow-item" role="menuitem" data-menu-act="refresh"><span class="material-symbols-outlined" aria-hidden="true">refresh</span> Refresh feed now</button>` : ''}
            ${sourceUrl ? `<div class="df-overflow-sep"></div><a class="df-overflow-item" role="menuitem" href="${escapeHtml(sourceUrl)}" target="_blank" rel="noopener noreferrer"><span class="material-symbols-outlined" aria-hidden="true">open_in_new</span> Open source reference</a>` : ''}
        `;
        document.body.appendChild(menu);
        const rect = anchorBtn.getBoundingClientRect();
        const mw = menu.offsetWidth || 200;
        const mh = menu.offsetHeight || 180;
        const left = Math.max(8, Math.min(rect.right - mw, window.innerWidth - mw - 8));
        const top = (rect.bottom + mh + 8 > window.innerHeight) ? Math.max(8, rect.top - mh - 4) : (rect.bottom + 4);
        menu.style.left = left + 'px';
        menu.style.top = top + 'px';
        dfOpenMenuEl = menu;
        menu.addEventListener('click', async ev => {
            const item = ev.target.closest('[data-menu-act]');
            if (!item) { closeFeedOverflowMenu(); return; }
            const act = item.dataset.menuAct;
            closeFeedOverflowMenu();
            if (act === 'details') openFeedDetailDrawer(feedId, 'overview');
            else if (act === 'indicators') openFeedDetailDrawer(feedId, 'indicators');
            else if (act === 'csv') downloadFeeds([feedId]);
            else if (act === 'oai-json') {
                const link = document.createElement('a');
                link.href = API_BASE + '/api/feeds/offensive-ai-intel/export?format=json';
                link.download = 'offensive-ai-intelligence.json';
                document.body.append(link); link.click(); link.remove();
            } else if (act === 'refresh') {
                await triggerSingleFeedRefresh(feedId);
            }
        });
    }

    async function triggerSingleFeedRefresh(fid) {
        try {
            if (fid === 'offensive_ai_intel') {
                const response = await fetch(API_BASE + '/api/feeds/offensive-ai-intel/refresh?force=true', { method: 'POST', headers: feedTipHeaders() });
                const data = await response.json().catch(() => ({}));
                if (!response.ok || !data.ok) throw new Error(data.detail || data.result?.reason || 'Refresh failed');
                if (data.result?.syncing) { showNotification('AOF Intelligence synchronization is already running.'); return; }
                setFeedSources(data.sources || cachedFeedSources);
                showNotification('AOF Intelligence refreshed.');
            } else {
                const r = await fetch(API_BASE + '/api/feeds/' + encodeURIComponent(fid) + '/refresh', { method: 'POST', headers: feedTipHeaders() });
                const d = await r.json().catch(() => ({}));
                if (!r.ok) throw new Error(d.detail || 'Refresh failed');
                showNotification('Feed refreshed.');
                await loadFeedCatalog(false);
            }
            if (dfActiveDrawerFeedId === fid) renderFeedDrawerContent();
        } catch (err) {
            showNotification(err.message);
        }
    }

    function openFeedDetailDrawer(feedId, tab = 'overview') {
        const feed = cachedFeedSources.find(f => f.id === feedId);
        const overlay = document.getElementById('df-drawer-overlay');
        if (!feed || !overlay) return;
        dfActiveDrawerFeedId = feedId;
        dfActiveDrawerTab = tab;
        overlay.hidden = false;
        renderFeedDrawerContent();
        document.getElementById('df-drawer-close')?.focus();
    }

    function closeFeedDetailDrawer() {
        const overlay = document.getElementById('df-drawer-overlay');
        if (overlay) overlay.hidden = true;
        dfActiveDrawerFeedId = null;
    }

    function renderFeedDrawerContent() {
        const feed = cachedFeedSources.find(f => f.id === dfActiveDrawerFeedId);
        if (!feed) return;
        const prov = resolveFeedProvider(feed);
        const st = getFeedOperationalStatus(feed);
        const isAdmin = window.MantisAuth?.isAdmin ? window.MantisAuth.isAdmin() : true;
        const locked = feed.status === 'not-configured';
        const downloadable = canDownloadFeed(feed);
        const sourceUrl = /^https?:\/\//i.test(feed.source_url || '') ? feed.source_url : '';

        const provIconEl = document.getElementById('df-drawer-provider-icon');
        if (provIconEl) provIconEl.innerHTML = `<span class="material-symbols-outlined" aria-hidden="true">${escapeHtml(prov.icon)}</span>`;
        const provNameEl = document.getElementById('df-drawer-provider-name');
        if (provNameEl) provNameEl.textContent = prov.name;
        const statusEl = document.getElementById('df-drawer-status-pill');
        if (statusEl) statusEl.innerHTML = `<span class="df-status-pill ${st.cls}"><span class="df-status-dot" aria-hidden="true"></span>${escapeHtml(st.label)}</span>`;
        const titleEl = document.getElementById('df-drawer-title');
        if (titleEl) titleEl.textContent = feed.name || feed.id;

        const quickEl = document.getElementById('df-drawer-quick-actions');
        if (quickEl) {
            quickEl.innerHTML = `
                <button type="button" class="btn-secondary" data-drawer-act="csv" ${!downloadable || feedDownloadPending ? 'disabled' : ''}><span class="material-symbols-outlined" aria-hidden="true">download</span> Download CSV</button>
                ${isAdmin && feed.enabled && !locked && !feed.requires_tip_key ? `<button type="button" class="btn-secondary" data-drawer-act="refresh"><span class="material-symbols-outlined" aria-hidden="true">refresh</span> Refresh now</button>` : ''}
                ${sourceUrl ? `<a class="btn-secondary" href="${escapeHtml(sourceUrl)}" target="_blank" rel="noopener noreferrer"><span class="material-symbols-outlined" aria-hidden="true">open_in_new</span> Source URL</a>` : ''}
            `;
            quickEl.querySelector('[data-drawer-act="csv"]')?.addEventListener('click', () => downloadFeeds([feed.id]));
            quickEl.querySelector('[data-drawer-act="refresh"]')?.addEventListener('click', () => triggerSingleFeedRefresh(feed.id));
        }

        document.querySelectorAll('[data-df-drawer-tab]').forEach(btn => {
            const active = btn.dataset.dfDrawerTab === dfActiveDrawerTab;
            btn.classList.toggle('active', active);
            btn.setAttribute('aria-selected', String(active));
        });

        const body = document.getElementById('df-drawer-body');
        if (!body) return;

        if (dfActiveDrawerTab === 'overview') {
            const cadence = feed.refresh_interval_seconds
                ? (feed.refresh_interval_seconds >= 86400 ? Math.round(feed.refresh_interval_seconds / 86400) + 'd' : Math.round(feed.refresh_interval_seconds / 3600) + 'h')
                : 'Default';
            const types = (feed.indicator_type || '').split(',').map(s => s.trim().toUpperCase()).filter(Boolean);
            const oaiDelta = feed.id === 'offensive_ai_intel' && (feed.added_count || feed.updated_count || feed.expired_count)
                ? `<div class="df-kv-card full"><span class="df-kv-label">Latest Delta</span><span class="df-kv-value mono">+${Number(feed.added_count || 0).toLocaleString()} added · ~${Number(feed.updated_count || 0).toLocaleString()} updated · −${Number(feed.expired_count || 0).toLocaleString()} expired</span></div>`
                : '';
            const isFailed = st.key === 'failed';
            const noticeIcon = isFailed ? 'error' : 'warning';
            body.innerHTML = `
                ${st.attention ? `<div class="df-drawer-notice ${isFailed ? 'err' : 'warn'}"><span class="material-symbols-outlined" aria-hidden="true">${noticeIcon}</span><div><strong>${escapeHtml(st.label)}:</strong> ${escapeHtml(st.detail)}</div></div>` : ''}
                <div class="df-kv-grid">
                    <div class="df-kv-card full"><span class="df-kv-label">Description</span><span class="df-kv-value">${escapeHtml(feed.description || 'No description provided.')}</span></div>
                    <div class="df-kv-card"><span class="df-kv-label">Provider</span><span class="df-kv-value">${escapeHtml(prov.name)}</span></div>
                    <div class="df-kv-card"><span class="df-kv-label">Classification</span><span class="df-kv-value">${feed.is_dynamic ? 'Community directory' : 'Built-in'}</span></div>
                    <div class="df-kv-card"><span class="df-kv-label">Cached records</span><span class="df-kv-value mono">${feed.last_success || Number(feed.record_count || 0) > 0 ? Number(feed.record_count || 0).toLocaleString() : 'Not synced'}</span></div>
                    <div class="df-kv-card"><span class="df-kv-label">Enabled state</span><span class="df-kv-value">${feed.enabled ? 'Enabled' : 'Disabled'}</span></div>
                    <div class="df-kv-card"><span class="df-kv-label">Indicator types</span><span class="df-kv-value">${types.length ? types.map(t => '<span class="df-type-pill">' + escapeHtml(t) + '</span>').join(' ') : 'Unspecified'}</span></div>
                    <div class="df-kv-card"><span class="df-kv-label">Refresh cadence</span><span class="df-kv-value mono">${escapeHtml(cadence)}</span></div>
                    <div class="df-kv-card"><span class="df-kv-label">Last synced</span><span class="df-kv-value mono">${escapeHtml(feed.last_success ? feed.last_success.replace('T', ' ') + ' UTC' : 'Never')}</span></div>
                    <div class="df-kv-card"><span class="df-kv-label">Data freshness</span><span class="df-kv-value">${feed.is_stale ? 'Stale' : (feed.last_success ? 'Within expected cadence' : 'Not yet synchronized')}</span></div>
                    ${oaiDelta}
                    <div class="df-kv-card full"><span class="df-kv-label">Source URL</span><span class="df-kv-value mono">${sourceUrl ? `<a href="${escapeHtml(sourceUrl)}" target="_blank" rel="noopener noreferrer" style="color:#93c5fd;">${escapeHtml(sourceUrl)}</a>` : 'Not specified'}</span></div>
                </div>
            `;
        } else if (dfActiveDrawerTab === 'indicators') {
            body.innerHTML = `
                <div class="df-drawer-ind-controls">
                    <input type="search" id="df-drawer-ind-q" class="hd-input" placeholder="Filter indicators in this feed…" aria-label="Filter feed indicators" style="flex:1;min-width:160px;">
                    <select id="df-drawer-ind-type" class="hd-input" aria-label="Indicator type" style="max-width:120px;">
                        <option value="">All types</option>
                        <option value="ip">IP</option>
                        <option value="domain">Domain</option>
                        <option value="url">URL</option>
                        <option value="cidr">CIDR</option>
                        <option value="asn">ASN</option>
                        <option value="sha256">SHA-256</option>
                        <option value="md5">MD5</option>
                    </select>
                    <button type="button" id="df-drawer-ind-go" class="btn-secondary">Filter</button>
                </div>
                <p id="df-drawer-ind-status" class="hd-muted" style="margin:0;font-size:.76rem;">Loading cached indicators…</p>
                <div class="hd-table-wrap"><table class="hd-table"><thead><tr><th>Indicator</th><th>Type</th><th>Category</th><th>Actions</th></tr></thead><tbody id="df-drawer-ind-tbody"></tbody></table></div>
                <div id="df-drawer-ind-pager" class="sigma-pagination-bar tgm-pager" style="display:none;"><span class="sigma-pagination-info"></span><div class="sigma-pagination-controls"></div></div>
            `;
            document.getElementById('df-drawer-ind-go')?.addEventListener('click', () => loadDrawerFeedIndicators(feed.id, 1));
            document.getElementById('df-drawer-ind-q')?.addEventListener('keydown', e => { if (e.key === 'Enter') loadDrawerFeedIndicators(feed.id, 1); });
            document.getElementById('df-drawer-ind-type')?.addEventListener('change', () => loadDrawerFeedIndicators(feed.id, 1));
            loadDrawerFeedIndicators(feed.id, 1);
        } else if (dfActiveDrawerTab === 'licensing') {
            const licStatus = feed.license_status === 'restricted' ? 'Restricted' : (feed.license_status === 'not_stated' ? 'Not stated' : (feed.license_status || 'Not stated'));
            const licNote = feed.permission_note || feed.license_note || (feed.license_status === 'not_stated' ? 'License not stated by upstream publisher — verify upstream terms before redistributing.' : 'Follow upstream publisher attribution and terms.');
            const exportText = feed.export_blocked ? 'Blocked (redistribution restricted by source policy)' : (canDownloadFeed(feed) ? 'Permitted (CSV' + (feed.id === 'offensive_ai_intel' ? ' / JSON' : '') + ')' : 'Unavailable (no cached records or credentials missing)');
            body.innerHTML = `
                <div class="df-drawer-notice ${feed.export_blocked || feed.license_status === 'restricted' ? 'warn' : ''}">
                    <span class="material-symbols-outlined" aria-hidden="true">gavel</span>
                    <div><strong>Source terms &amp; attribution:</strong> ${escapeHtml(licNote)}</div>
                </div>
                <div class="df-kv-grid">
                    <div class="df-kv-card"><span class="df-kv-label">Provider / Attribution</span><span class="df-kv-value">${escapeHtml(prov.name)}</span></div>
                    <div class="df-kv-card"><span class="df-kv-label">License status</span><span class="df-kv-value">${escapeHtml(licStatus)}</span></div>
                    <div class="df-kv-card full"><span class="df-kv-label">Export eligibility</span><span class="df-kv-value">${escapeHtml(exportText)}</span></div>
                    <div class="df-kv-card full"><span class="df-kv-label">Corroboration caveat</span><span class="df-kv-value">Presence in a reputation feed is a source-reported observation and does not independently confirm maliciousness or current compromise.</span></div>
                </div>
            `;
        } else if (dfActiveDrawerTab === 'history') {
            const hasErr = !!(feed.error || feed.problem_text || feed.disabled_reason);
            body.innerHTML = `
                <div class="df-kv-grid">
                    <div class="df-kv-card"><span class="df-kv-label">Last successful sync</span><span class="df-kv-value mono">${escapeHtml(feed.last_success ? feed.last_success.replace('T', ' ') + ' UTC' : 'Never')}</span></div>
                    <div class="df-kv-card"><span class="df-kv-label">Last sync attempt</span><span class="df-kv-value mono">${escapeHtml(feed.last_attempt ? feed.last_attempt.replace('T', ' ') + ' UTC' : 'None recorded')}</span></div>
                    <div class="df-kv-card"><span class="df-kv-label">Next scheduled refresh</span><span class="df-kv-value mono">${escapeHtml(feed.next_refresh ? feed.next_refresh.replace('T', ' ') + ' UTC' : 'Not scheduled')}</span></div>
                    <div class="df-kv-card"><span class="df-kv-label">Backend status</span><span class="df-kv-value mono">${escapeHtml(feed.status || 'unknown')}</span></div>
                </div>
                ${hasErr ? `<div class="df-drawer-notice ${feed.problem || feed.error ? 'err' : 'warn'}"><span class="material-symbols-outlined" aria-hidden="true">${feed.problem || feed.error ? 'error' : 'info'}</span><div><strong>Operational diagnostic:</strong><br>${escapeHtml(feed.problem_text || feed.error || feed.disabled_reason)}</div></div>` : `<div class="df-drawer-notice"><span class="material-symbols-outlined" aria-hidden="true">history</span><div>No synchronization errors recorded for this feed. Historical per-run logs are not retained beyond the latest sync metadata.</div></div>`}
            `;
        }
    }

    async function loadDrawerFeedIndicators(sourceId, page = 1) {
        const tbody = document.getElementById('df-drawer-ind-tbody');
        const statusEl = document.getElementById('df-drawer-ind-status');
        const pager = document.getElementById('df-drawer-ind-pager');
        if (!tbody) return;
        const q = (document.getElementById('df-drawer-ind-q')?.value || '').trim();
        const type = document.getElementById('df-drawer-ind-type')?.value || '';
        tbody.innerHTML = '<tr><td colspan="4" class="hd-muted">Loading…</td></tr>';
        try {
            const params = new URLSearchParams({ source: sourceId, q, indicator_type: type, limit: '20', offset: String((page - 1) * 20) });
            const res = await fetch(API_BASE + '/api/feeds/indicators?' + params);
            const data = await res.json();
            if (!res.ok) throw new Error(data.detail || 'Could not load indicators');
            const items = data.items || [];
            if (statusEl) statusEl.textContent = `Showing ${items.length} of ${Number(data.total || 0).toLocaleString()} cached rows for this feed.`;
            tbody.innerHTML = items.map((it, idx) => `<tr>
                <td class="hd-mono" style="word-break:break-all;">${escapeHtml(it.indicator)}</td>
                <td>${escapeHtml((it.indicator_type || '').toUpperCase())}</td>
                <td>${escapeHtml(it.category || 'Uncategorized')}</td>
                <td style="white-space:nowrap;">
                    <button type="button" class="sigma-btn-secondary hd-small" data-df-d-detail="${escapeHtml(it.indicator)}">Details</button>
                    <button type="button" class="sigma-btn-secondary hd-small" data-df-d-ioc="${escapeHtml(it.indicator)}">IOC</button>
                    <button type="button" class="sigma-btn-secondary hd-small" data-df-d-case="${idx}">Case</button>
                </td>
            </tr>`).join('') || '<tr><td colspan="4" class="hd-muted">No cached indicators found for this feed.</td></tr>';
            tbody.querySelectorAll('[data-df-d-detail]').forEach(b => b.addEventListener('click', () => openFeedIndicatorDetail(b.dataset.dfDDetail)));
            tbody.querySelectorAll('[data-df-d-ioc]').forEach(b => b.addEventListener('click', () => {
                closeFeedDetailDrawer();
                document.querySelector('.nav-item[data-tab="ioc-search"]')?.click();
                const input = document.getElementById('ioc-input');
                if (input) { input.value = b.dataset.dfDIoc; input.dispatchEvent(new Event('input', { bubbles: true })); input.focus(); }
            }));
            tbody.querySelectorAll('[data-df-d-case]').forEach(b => b.addEventListener('click', () => {
                const it = items[Number(b.dataset.dfDCase)];
                if (!it || !window.CaseTools) return;
                window.CaseTools.addToCase({
                    title: 'Add feed indicator observation to case',
                    open: 'evidence',
                    items: [window.CaseTools.evidenceItem({
                        kind: 'observation',
                        title: `Feed indicator ${it.indicator} (${it.source_name})`,
                        source: `Data Feeds (${it.source_name})`,
                        record_id: `feed:${it.source}:${it.normalized_value}`,
                        published_at: it.first_seen || it.last_seen || '',
                        collected_at: it.synced_at || new Date().toISOString(),
                        snapshot: {
                            evidence_type: 'reputation_feed_observation',
                            indicator: it.indicator,
                            indicator_type: it.indicator_type,
                            source: it.source,
                            source_name: it.source_name,
                            category: it.category || '',
                            first_seen: it.first_seen || '',
                            last_seen: it.last_seen || '',
                            synced_at: it.synced_at || '',
                            license_status: it.license_status || 'not_stated',
                            verification: 'Source-reported reputation feed entry; listing does not independently confirm malicious activity.',
                        }
                    })]
                });
            }));
            if (pager) window.renderPager(pager, { page, pageSize: 20, total: Number(data.total || 0), noun: 'rows', onGo: next => loadDrawerFeedIndicators(sourceId, next) });
        } catch (err) {
            tbody.innerHTML = `<tr><td colspan="4" class="hd-restricted">${escapeHtml(err.message)}</td></tr>`;
        }
    }

    async function refreshKasperskyFeeds(force = false) {
        const res = await fetch(API_BASE + '/api/feeds/kaspersky/refresh?force=' + force, {
            method: 'POST', headers: feedTipHeaders()
        });
        if (!res.ok) throw new Error('Kaspersky feed refresh failed (HTTP ' + res.status + ')');
        return (await res.json()).sources;
    }

    async function updateKasperskyFeedHealth(force = false) {
        const refreshed = await refreshKasperskyFeeds(force);
        for (const feed of refreshed.filter(row => row.requires_tip_key)) {
            const current = cachedFeedSources.find(row => row.id === feed.id);
            if (current) {
                current.last_success = feed.last_success;
                current.record_count = feed.record_count;
                current.error = feed.error;
                current.sync_stage = feed.sync_stage;
            }
        }
        renderFeedTable();
    }

    setInterval(() => {
        if (feedTipHeaders()['x-tip-key']) updateKasperskyFeedHealth().catch(console.error);
    }, 60 * 60 * 1000);

    async function pollFeedStatuses() {
        if (!feedPane || feedPane.style.display === 'none' || !cachedFeedSources.length
            || feedStatusPolling || pendingFeedToggles.size) return;
        feedStatusPolling = true;
        const currentSources = cachedFeedSources;
        try {
            const response = await fetch(API_BASE + '/api/feeds/catalog', { headers: feedTipHeaders(), cache: 'no-store' });
            if (!response.ok) return;
            const { sources } = await response.json();
            if (!Array.isArray(sources) || cachedFeedSources !== currentSources || pendingFeedToggles.size
                || feedPane.style.display === 'none' || JSON.stringify(sources) === JSON.stringify(currentSources)) return;
            setFeedSources(sources);
        } catch (error) {
            console.debug('Could not refresh feed status:', error);
        } finally {
            feedStatusPolling = false;
        }
    }

    setInterval(pollFeedStatuses, 4000);

    function setFeedSources(sources) {
        cachedFeedSources = sources;
        const available = new Set(sources.filter(canDownloadFeed).map(feed => feed.id));
        for (const id of selectedFeedDownloads) {
            if (!available.has(id)) selectedFeedDownloads.delete(id);
        }
        renderFeedTable();
    }

    async function loadFeedCatalog(forceSync = false) {
        if (!feedTable) return;
        if (!cachedFeedSources.length) {
            feedTable.innerHTML = '<tr><td class="df-empty" colspan="8">Loading feeds…</td></tr>';
        }
        try {
            const suffix = forceSync ? '/sync' : '';
            const response = await fetch(API_BASE + '/api/feeds/catalog' + suffix, {
                method: forceSync ? 'POST' : 'GET', headers: feedTipHeaders()
            });
            const data = await response.json();
            if (!response.ok) throw new Error(data.detail || 'Could not load the feed directory.');
            if (typeof data.unique_indicators === 'number') window._dfUniqueIndicators = data.unique_indicators;
            setFeedSources(data.sources || []);
            bindFeedIndicatorBrowser();
            if (cachedFeedSources.some(feed => feed.requires_tip_key && feed.enabled)) {
                updateKasperskyFeedHealth(forceSync).catch(error => showNotification(error.message));
            }
        } catch (error) {
            document.getElementById('feeds-showing-count').textContent = error.message;
            if (!cachedFeedSources.length) {
                feedTable.innerHTML = '<tr><td class="df-empty" colspan="8">Could not load feeds. Try syncing the directory.</td></tr>';
            }
        }
    }

    let dfIndBound = false;
    let dfIndPage = 1;
    function bindFeedIndicatorBrowser() {
        if (dfIndBound) return;
        const btn = document.getElementById('btn-feeds-browse-indicators');
        const panel = document.getElementById('df-indicators-panel');
        if (!btn || !panel) return;
        dfIndBound = true;
        btn.addEventListener('click', () => {
            const show = panel.hidden;
            panel.hidden = !show;
            btn.setAttribute('aria-pressed', String(show));
            if (show) loadFeedIndicators(1);
        });
        document.getElementById('df-ind-search-btn')?.addEventListener('click', () => loadFeedIndicators(1));
        document.getElementById('df-ind-q')?.addEventListener('keydown', e => { if (e.key === 'Enter') loadFeedIndicators(1); });
        document.getElementById('df-ind-type')?.addEventListener('change', () => loadFeedIndicators(1));
        document.getElementById('df-ind-since')?.addEventListener('change', () => loadFeedIndicators(1));
    }

    async function loadFeedIndicators(page = 1) {
        dfIndPage = page;
        const tbody = document.getElementById('df-ind-tbody');
        const statusEl = document.getElementById('df-ind-status');
        const pager = document.getElementById('df-ind-pager');
        if (!tbody) return;
        const q = (document.getElementById('df-ind-q')?.value || '').trim();
        const type = document.getElementById('df-ind-type')?.value || '';
        const since = document.getElementById('df-ind-since')?.value || '';
        tbody.innerHTML = '<tr><td colspan="6" class="hd-muted">Loading cached indicators…</td></tr>';
        try {
            const params = new URLSearchParams({ q, indicator_type: type, since, limit: '25', offset: String((page - 1) * 25) });
            const res = await fetch(API_BASE + '/api/feeds/indicators?' + params);
            const data = await res.json();
            if (!res.ok) throw new Error(data.detail || 'Could not load indicators');
            const items = data.items || [];
            if (statusEl) statusEl.textContent = `Showing ${items.length} of ${Number(data.total || 0).toLocaleString()} feed rows (${Number(data.unique_indicators || 0).toLocaleString()} unique cached indicators). Multiple feed listings do not confirm independent corroboration.`;
            tbody.innerHTML = items.map((it, idx) => `<tr>
                <td class="hd-mono">${escapeHtml(it.indicator)}${it.feed_count > 1 ? ` <span class="sigma-badge status" title="${escapeHtml(it.corroboration_note)}">${it.feed_count} feeds</span>` : ''}</td>
                <td>${escapeHtml((it.indicator_type || '').toUpperCase())}</td>
                <td>${escapeHtml(it.source_name || it.source)}</td>
                <td>${escapeHtml(it.category || 'Uncategorized')}</td>
                <td class="hd-mono">${escapeHtml((it.last_seen || it.synced_at || '').slice(0, 19) || 'Unknown')}</td>
                <td style="white-space:nowrap;">
                    <button type="button" class="sigma-btn-secondary hd-small" data-df-ind-detail="${escapeHtml(it.indicator)}">Details</button>
                    <button type="button" class="sigma-btn-secondary hd-small" data-df-ind-ioc="${escapeHtml(it.indicator)}">IOC Search</button>
                    <button type="button" class="sigma-btn-secondary hd-small" data-df-ind-case="${idx}">Add to Case</button>
                </td>
            </tr>`).join('') || '<tr><td colspan="6" class="hd-muted">No cached feed indicators match these filters.</td></tr>';
            tbody.querySelectorAll('[data-df-ind-detail]').forEach(b => b.addEventListener('click', () => openFeedIndicatorDetail(b.dataset.dfIndDetail)));
            tbody.querySelectorAll('[data-df-ind-ioc]').forEach(b => b.addEventListener('click', () => {
                document.querySelector('.nav-item[data-tab="ioc-search"]')?.click();
                const input = document.getElementById('ioc-input');
                if (input) { input.value = b.dataset.dfIndIoc; input.dispatchEvent(new Event('input', { bubbles: true })); input.focus(); }
            }));
            tbody.querySelectorAll('[data-df-ind-case]').forEach(b => b.addEventListener('click', () => {
                const it = items[Number(b.dataset.dfIndCase)];
                if (!it || !window.CaseTools) return;
                window.CaseTools.addToCase({
                    title: 'Add feed indicator observation to case',
                    open: 'evidence',
                    items: [window.CaseTools.evidenceItem({
                        kind: 'observation',
                        title: `Feed indicator ${it.indicator} (${it.source_name})`,
                        source: `Data Feeds (${it.source_name})`,
                        record_id: `feed:${it.source}:${it.normalized_value}`,
                        published_at: it.first_seen || it.last_seen || '',
                        collected_at: it.synced_at || new Date().toISOString(),
                        snapshot: {
                            evidence_type: 'reputation_feed_observation',
                            indicator: it.indicator,
                            indicator_type: it.indicator_type,
                            source: it.source,
                            source_name: it.source_name,
                            category: it.category || '',
                            first_seen: it.first_seen || '',
                            last_seen: it.last_seen || '',
                            synced_at: it.synced_at || '',
                            license_status: it.license_status || 'not_stated',
                            verification: 'Source-reported reputation feed entry; listing does not independently confirm malicious activity.',
                        }
                    })]
                });
            }));
            if (pager) window.renderPager(pager, { page, pageSize: 25, total: Number(data.total || 0), noun: 'rows', onGo: next => loadFeedIndicators(next) });
        } catch (err) {
            tbody.innerHTML = `<tr><td colspan="6" class="hd-restricted">${escapeHtml(err.message)}</td></tr>`;
        }
    }

    async function openFeedIndicatorDetail(indicatorValue) {
        const openModal = window.MantisUtils?.openModal;
        if (!openModal) return;
        const modal = openModal({
            title: `Feed indicator: ${indicatorValue}`,
            body: '<p class="hd-muted">Loading per-source feed records…</p>',
            footer: '<button type="button" class="sigma-btn-secondary" data-modal-close>Close</button>'
        });
        try {
            const res = await fetch(API_BASE + '/api/feeds/indicators/detail?' + new URLSearchParams({ value: indicatorValue }));
            const d = await res.json();
            if (!res.ok) throw new Error(d.detail || 'Could not load indicator details');
            const rows = d.sources || [];
            modal.querySelector('.mantis-modal-body').innerHTML = `
                <p class="hd-alert"><span class="material-symbols-outlined" aria-hidden="true">info</span> <span>${escapeHtml(d.corroboration_note || 'Per-source feed listings are shown separately.')}${d.has_conflicting_categories ? ' <strong>Multiple distinct categories reported across feeds.</strong>' : ''}</span></p>
                <div class="hd-table-wrap"><table class="hd-table"><thead><tr><th>Source</th><th>Category</th><th>Confidence</th><th>First / Last Seen</th><th>Synced</th><th>License</th></tr></thead><tbody>${rows.map(r => `<tr>
                    <td><strong>${escapeHtml(r.source_name)}</strong></td>
                    <td>${escapeHtml(r.category || 'Uncategorized')}</td>
                    <td>${escapeHtml(r.confidence || 'Not reported')}</td>
                    <td class="hd-mono">${escapeHtml(r.first_seen || '—')} / ${escapeHtml(r.last_seen || '—')}</td>
                    <td class="hd-mono">${escapeHtml(r.synced_at || '—')}</td>
                    <td>${escapeHtml(r.license_status === 'restricted' ? 'Restricted' : 'Not stated')}</td>
                </tr>`).join('') || '<tr><td colspan="6" class="hd-muted">No cached rows found.</td></tr>'}</tbody></table></div>`;
        } catch (err) {
            modal.querySelector('.mantis-modal-body').innerHTML = `<p class="hd-alert error">${escapeHtml(err.message)}</p>`;
        }
    }

    async function toggleDataFeeds(feeds, enabled) {
        for (const feed of feeds) pendingFeedToggles.add(feed.id);
        renderFeedTable();
        const results = await Promise.allSettled(feeds.map(async feed => {
            const response = await fetch(API_BASE + '/api/feeds/toggle', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', ...feedTipHeaders() },
                body: JSON.stringify({ id: feed.id, enabled })
            });
            const data = await response.json();
            if (!response.ok || !data.ok) throw new Error(data.detail || 'Could not update ' + feed.name);
            feed.enabled = enabled;
            feed.disabled_kind = feed.disabled_reason = '';
        }));
        for (const feed of feeds) pendingFeedToggles.delete(feed.id);
        renderFeedTable();
        const failure = results.find(result => result.status === 'rejected');
        if (failure) showNotification(failure.reason.message);
        if (enabled && feeds.some(feed => feed.requires_tip_key && feed.enabled)) {
            updateKasperskyFeedHealth().catch(error => showNotification(error.message));
        }
    }

    async function downloadFeeds(feedIds) {
        if (!feedIds.length || feedDownloadPending) return;
        feedDownloadPending = true;
        renderFeedTable();
        try {
            const fullOffensiveAIExport = feedIds.length === 1 && feedIds[0] === 'offensive_ai_intel';
            const response = await fetch(fullOffensiveAIExport ? API_BASE + '/api/feeds/offensive-ai-intel/export?format=csv' : API_BASE + '/api/feeds/export', fullOffensiveAIExport ? {
                headers: feedTipHeaders()
            } : {
                method: 'POST', headers: { 'Content-Type': 'application/json', ...feedTipHeaders() },
                body: JSON.stringify({ feed_ids: feedIds })
            });
            if (!response.ok) {
                const data = await response.json().catch(() => ({}));
                throw new Error(data.detail || 'CSV download failed.');
            }
            const url = URL.createObjectURL(await response.blob());
            const link = document.createElement('a');
            link.href = url;
            link.download = 'mantis-' + (feedIds.length === 1 ? feedIds[0].replace(/[^a-z0-9_-]/gi, '-') : 'data-feeds') + '.csv';
            document.body.append(link);
            link.click();
            link.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        } catch (error) {
            showNotification(error.message);
        } finally {
            feedDownloadPending = false;
            renderFeedTable();
        }
    }

    feedPane?.addEventListener('change', event => {
        const input = event.target;
        const selectId = input.dataset.dfSelect;
        if (selectId || input.id === 'df-select-visible') {
            const ids = selectId ? [selectId] : getFilteredFeeds().filter(canDownloadFeed).map(feed => feed.id);
            for (const id of ids) {
                if (input.checked) selectedFeedDownloads.add(id);
                else selectedFeedDownloads.delete(id);
            }
            for (const checkbox of feedTable.querySelectorAll('[data-df-select]')) {
                checkbox.checked = selectedFeedDownloads.has(checkbox.dataset.dfSelect);
                checkbox.closest('tr').classList.toggle('df-selected', checkbox.checked);
            }
            updateFeedCounts(getFilteredFeeds());
        } else if (input.dataset.feedId) {
            const feed = cachedFeedSources.find(row => row.id === input.dataset.feedId);
            if (feed && !pendingFeedToggles.has(feed.id)) toggleDataFeeds([feed], input.checked);
        }
    });

    feedTable?.addEventListener('click', event => {
        const grpRow = event.target.closest('[data-df-group-toggle]');
        if (grpRow) {
            const key = grpRow.dataset.dfGroupToggle;
            if (dfCollapsedProviders.has(key)) dfCollapsedProviders.delete(key);
            else dfCollapsedProviders.add(key);
            try { localStorage.setItem(DF_PREF_COLLAPSED, JSON.stringify([...dfCollapsedProviders])); } catch (_) {}
            renderFeedTable();
            return;
        }
        const drawerBtn = event.target.closest('[data-df-open-drawer]');
        if (drawerBtn) {
            openFeedDetailDrawer(drawerBtn.dataset.dfOpenDrawer, 'overview');
            return;
        }
        const menuBtn = event.target.closest('[data-df-menu]');
        if (menuBtn) {
            event.stopPropagation();
            const fid = menuBtn.dataset.dfMenu;
            if (dfOpenMenuEl && dfOpenMenuEl.dataset.forFeed === fid) {
                closeFeedOverflowMenu();
            } else {
                openFeedOverflowMenu(fid, menuBtn);
                if (dfOpenMenuEl) dfOpenMenuEl.dataset.forFeed = fid;
            }
            return;
        }
        const oaiRefresh = event.target.closest('[data-oai-refresh]');
        if (oaiRefresh) {
            oaiRefresh.disabled = true;
            triggerSingleFeedRefresh('offensive_ai_intel').finally(() => { oaiRefresh.disabled = false; });
            return;
        }
        const singleRefresh = event.target.closest('[data-df-refresh]');
        if (singleRefresh) {
            singleRefresh.disabled = true;
            triggerSingleFeedRefresh(singleRefresh.dataset.dfRefresh).finally(() => { singleRefresh.disabled = false; });
            return;
        }
        if (event.target.closest('[data-oai-json]')) {
            const link = document.createElement('a'); link.href = API_BASE + '/api/feeds/offensive-ai-intel/export?format=json';
            link.download = 'offensive-ai-intelligence.json'; document.body.append(link); link.click(); link.remove(); return;
        }
        const button = event.target.closest('[data-df-download]');
        if (button) downloadFeeds([button.dataset.dfDownload]);
    });
    feedTable?.addEventListener('keydown', event => {
        if (event.key !== 'Enter' && event.key !== ' ') return;
        const grpRow = event.target.closest('[data-df-group-toggle]');
        if (!grpRow) return;
        event.preventDefault();
        grpRow.click();
    });
    document.addEventListener('click', event => {
        if (dfOpenMenuEl && !dfOpenMenuEl.contains(event.target) && !event.target.closest('[data-df-menu]')) {
            closeFeedOverflowMenu();
        }
    });
    document.addEventListener('keydown', event => {
        if (event.key === 'Escape') {
            if (dfOpenMenuEl) closeFeedOverflowMenu();
            else if (dfActiveDrawerFeedId) closeFeedDetailDrawer();
        }
    });
    document.getElementById('df-provider-filter')?.addEventListener('change', event => {
        dfProviderFilter = event.target.value;
        renderFeedTable();
    });
    document.getElementById('df-type-filter')?.addEventListener('change', event => {
        dfTypeFilter = event.target.value;
        renderFeedTable();
    });
    document.getElementById('df-sort-select')?.addEventListener('change', event => {
        dfSortBy = event.target.value;
        renderFeedTable();
    });
    document.querySelectorAll('[data-df-view]').forEach(btn => {
        btn.addEventListener('click', () => {
            dfViewMode = btn.dataset.dfView === 'flat' ? 'flat' : 'grouped';
            try { localStorage.setItem(DF_PREF_VIEW, dfViewMode); } catch (_) {}
            renderFeedTable();
        });
    });
    document.getElementById('df-expand-all')?.addEventListener('click', () => {
        dfCollapsedProviders.clear();
        try { localStorage.setItem(DF_PREF_COLLAPSED, '[]'); } catch (_) {}
        renderFeedTable();
    });
    document.getElementById('df-collapse-all')?.addEventListener('click', () => {
        dfCollapsedProviders = new Set(cachedFeedSources.map(f => resolveFeedProvider(f).key));
        try { localStorage.setItem(DF_PREF_COLLAPSED, JSON.stringify([...dfCollapsedProviders])); } catch (_) {}
        renderFeedTable();
    });
    document.getElementById('df-attention-metric')?.addEventListener('click', () => {
        const next = activeFeedFilter === 'attention' ? 'all' : 'attention';
        const pill = document.querySelector(`[data-feed-filter="${next}"]`);
        if (pill) pill.click();
    });
    document.getElementById('df-drawer-close')?.addEventListener('click', closeFeedDetailDrawer);
    document.getElementById('df-drawer-overlay')?.addEventListener('click', event => {
        if (event.target.id === 'df-drawer-overlay') closeFeedDetailDrawer();
    });
    document.querySelectorAll('[data-df-drawer-tab]').forEach(btn => {
        btn.addEventListener('click', () => {
            dfActiveDrawerTab = btn.dataset.dfDrawerTab;
            renderFeedDrawerContent();
        });
    });
    document.getElementById('btn-feeds-download')?.addEventListener('click', () => downloadFeeds([...selectedFeedDownloads]));
    document.getElementById('df-clear-selection')?.addEventListener('click', () => {
        selectedFeedDownloads.clear();
        renderFeedTable();
    });
    document.getElementById('feeds-search-input')?.addEventListener('input', event => {
        feedsSearchQuery = event.target.value.trim().toLowerCase();
        renderFeedTable();
    });
    document.getElementById('feeds-filter-tabs')?.addEventListener('click', event => {
        const button = event.target.closest('[data-feed-filter]');
        if (!button) return;
        activeFeedFilter = button.dataset.feedFilter;
        for (const filter of document.querySelectorAll('[data-feed-filter]')) {
            const active = filter === button;
            filter.classList.toggle('active', active);
            filter.setAttribute('aria-pressed', String(active));
        }
        renderFeedTable();
    });
    document.getElementById('btn-sync-catalog')?.addEventListener('click', async event => {
        const button = event.currentTarget;
        button.disabled = true;
        try {
            await loadFeedCatalog(true);
        } finally {
            button.disabled = false;
        }
    });
    for (const [id, enabled] of [['btn-feeds-select-all', true], ['btn-feeds-deselect-all', false]]) {
        document.getElementById(id)?.addEventListener('click', event => {
            event.currentTarget.closest('details').open = false;
            const feeds = getFilteredFeeds().filter(feed =>
                !!feed.enabled !== enabled && feed.status !== 'not-configured' && !pendingFeedToggles.has(feed.id) && !(enabled && feed.disabled_reason)
            );
            if (feeds.length) toggleDataFeeds(feeds, enabled);
        });
    }


    const openSettingsSection = (section = activeSettingsSection || 'ai') => {
        window.openSettingsSection = openSettingsSection;

        const isWorkstation = (window.MANTIS_DEPLOYMENT && window.MANTIS_DEPLOYMENT.mode === 'workstation') ||
                              document.body.classList.contains('mantis-workstation-mode') ||
                              (window.MantisAuth?.getUser?.()?.mode === 'workstation');

        if (isWorkstation && (section === 'users' || section === 'deployment')) {
            section = 'api';
        } else if (section === 'users' || section === 'analysis-tools') {
            const user = window.MantisAuth?.getUser?.();
            const isServerAdmin = !isWorkstation && !!(user && user.role === 'admin');
            if (!isWorkstation && !isServerAdmin) {
                section = 'api';
            }
        }

        activeSettingsSection = SETTINGS_TITLES[section] ? section : 'ai';



        showSettingsShell();



        document.querySelectorAll('[data-settings-section-panel]').forEach(panel => {



            panel.classList.toggle('active', panel.dataset.settingsSectionPanel === activeSettingsSection);



        });



        window.openSettingsSection = openSettingsSection;
        settingsNavItems.forEach(item => {
            item.classList.toggle('active', item.dataset.settingsSection === activeSettingsSection);
        });

        updateApiCardStates();



        if (settingsView) settingsView.scrollTop = 0;



        if (tabTitle) tabTitle.textContent = SETTINGS_TITLES[activeSettingsSection];










        if (activeSettingsSection === 'analysis-tools') {
            window.refreshAnalysisTools?.();
        }

        if (activeSettingsSection === 'ai') {
            window.mantisAI?.reloadSettings?.({ preserveDirty: true });
        }



    };







    window.openSettingsSection = openSettingsSection;
    settingsNavItems.forEach(item => {
        item.addEventListener('click', () => openSettingsSection(item.dataset.settingsSection || 'ai'));
    });

    document.getElementById('btn-manage-feeds')?.addEventListener('click', () => {
        openSettingsSection('api');
    });

    if (settingsBtn) {
        settingsBtn.addEventListener('click', (e) => {
            e.preventDefault();
            e.stopPropagation();
            if (settingsFooter?.classList.contains('settings-expanded')) {
                settingsFooter.classList.remove('settings-expanded');
                settingsBtn.setAttribute('aria-expanded', 'false');
                return;
            }
            settingsFooter?.classList.add('settings-expanded');
            settingsBtn.setAttribute('aria-expanded', 'true');
        });
    }

    if (saveSettings) {



        saveSettings.addEventListener('click', () => {



            if (vtKeyInput) localStorage.setItem('ioc_vt_key', vtKeyInput.value.trim());



            if (abuseipdbKeyInput) localStorage.setItem('ioc_abuseipdb_key', abuseipdbKeyInput.value.trim());
            if (threatclusterKeyInput) localStorage.setItem('ioc_threatcluster_key', threatclusterKeyInput.value.trim());
            if (netapiKeyInput) localStorage.setItem('ioc_netapi_key', netapiKeyInput.value.trim());



            if (abusechKeyInput) localStorage.setItem('ioc_abusech_key', abusechKeyInput.value.trim());



            if (otxKeyInput) localStorage.setItem('ioc_otx_key', otxKeyInput.value.trim());



            if (triageKeyInput) localStorage.setItem('ioc_triage_key', triageKeyInput.value.trim());



            if (tipKeyInput) localStorage.setItem('ioc_tip_key', tipKeyInput.value.trim());
            updateTipFeatureControls();



            if (rwliveKeyInput) localStorage.setItem('ioc_rwlive_key', rwliveKeyInput.value.trim());






            if (threatbookKeyInput) localStorage.setItem('ioc_threatbook_key', threatbookKeyInput.value.trim());



            if (silentpushKeyInput) localStorage.setItem('ioc_silentpush_key', silentpushKeyInput.value.trim());



            if (driftnetKeyInput) localStorage.setItem('ioc_driftnet_key', driftnetKeyInput.value.trim());



            if (fofaKeyInput) localStorage.setItem('ioc_fofa_key', fofaKeyInput.value.trim());

            if (zoomeyeKeyInput) localStorage.setItem('ioc_zoomeye_key', zoomeyeKeyInput.value.trim());



            if (validinKeyInput) localStorage.setItem('ioc_validin_key', validinKeyInput.value.trim());



            if (pulsediveKeyInput) localStorage.setItem('ioc_pulsedive_key', pulsediveKeyInput.value.trim());



            if (urlscanKeyInput) localStorage.setItem('ioc_urlscan_key', urlscanKeyInput.value.trim());



            if (haKeyInput) localStorage.setItem('ioc_ha_key', haKeyInput.value.trim());



            if (malshareKeyInput) localStorage.setItem('ioc_malshare_key', malshareKeyInput.value.trim());



            if (shodanKeyInput) localStorage.setItem('ioc_shodan_key', shodanKeyInput.value.trim());



            if (censysKeyInput) localStorage.setItem('ioc_censys_key', censysKeyInput.value.trim());

            if (netlasKeyInput) localStorage.setItem('ioc_netlas_key', netlasKeyInput.value.trim());



            if (etugenKeyInput) localStorage.setItem('ioc_etugen_key', etugenKeyInput.value.trim());



            if (twitterKeyInput) localStorage.setItem('ioc_twitter_key', twitterKeyInput.value.trim());
            if (xOfficialKeyInput) localStorage.setItem('ioc_x_official_key', xOfficialKeyInput.value.trim());
            localStorage.setItem('ioc_x_provider', xProviderValue());



            if (githubKeyInput) localStorage.setItem('ioc_github_key', githubKeyInput.value.trim());



            if (githubReposInput) localStorage.setItem('ioc_github_repos', githubReposInput.value.trim());



            if (dnsdumpsterKeyInput) localStorage.setItem('ioc_dnsdumpster_key', dnsdumpsterKeyInput.value.trim());



            if (ransomlookKeyInput) localStorage.setItem('ioc_ransomlook_key', ransomlookKeyInput.value.trim());



            if (leaklookupKeyInput) localStorage.setItem('ioc_leaklookup_key', leaklookupKeyInput.value.trim());



            if (greynoiseKeyInput) localStorage.setItem('ioc_greynoise_key', greynoiseKeyInput.value.trim());



            if (leakixKeyInput) localStorage.setItem('ioc_leakix_key', leakixKeyInput.value.trim());



            if (phishstatsKeyInput) localStorage.setItem('ioc_phishstats_key', phishstatsKeyInput.value.trim());

            cveKeyInputs.forEach(([input, name]) => localStorage.setItem(name, input.value.trim()));



            if (mispUrlInput) localStorage.setItem('ioc_misp_url', mispUrlInput.value.trim());



            if (mispKeyInput) localStorage.setItem('ioc_misp_key', mispKeyInput.value.trim());



            if (mispVerifySslInput) localStorage.setItem('ioc_misp_verify_ssl', mispVerifySslInput.checked ? 'true' : 'false');

            if (window.MantisApiKeysUI && typeof window.MantisApiKeysUI.saveMwdbConfigIfDirty === 'function') {
                window.MantisApiKeysUI.saveMwdbConfigIfDirty().then((mwRes) => {
                    if (mwRes && !mwRes.ok) {
                        showNotification(mwRes.error || 'Failed to save MWDB configuration', 'error');
                    } else {
                        window.MantisApiKeysUI.captureSavedSnapshot();
                    }
                });
            }
            showNotification('Settings saved successfully!');
            const saveFeedback = document.getElementById('api-save-feedback'); if (saveFeedback) { saveFeedback.style.display = 'inline-flex'; setTimeout(() => { saveFeedback.style.display = 'none'; }, 3500); }



            updateApiCardStates();



            renderSourceSelector(); // Re-render after saving keys so states update



            if (typeof updateTabLocks === 'function') updateTabLocks();



        });



    }







    const saveReposBtn = document.getElementById('btn-save-repos');



    if (saveReposBtn) {



        saveReposBtn.addEventListener('click', async () => {



            const val = githubReposInput ? githubReposInput.value.trim() : '';
            if (githubReposInput) localStorage.setItem('ioc_github_repos', val);
            if (window.MantisAuth?.isServerMode?.()) {
                try {
                    const res = await fetch('/api/user/preferences/github_repos', {
                        method: 'PUT',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ value: val }),
                    });
                    if (!res.ok) throw new Error(`HTTP ${res.status}`);
                } catch (err) {
                    showNotification('Could not save GitHub Repositories to your server profile: ' + err.message);
                    return;
                }
            }



            showNotification('GitHub Repositories saved successfully!');



        });



    }







    // Source Selector



    // Deployment note: most API keys are stored in the browser (localStorage);



    // providers marked optional may also use server-side environment keys.



    // Primary source: backend capability registry (GET /api/meta/sources).



    // Hard-coded fallback below is used only if the metadata endpoint fails.



    const FALLBACK_SOURCES_BY_TAB = {



        hash: [



            { id: 'yara_forge', label: 'Local Yara Rules', icon: 'code', key: null },



            { id: 'threatcluster', label: 'ThreatCluster', icon: 'hub', key: 'threatcluster' },
            { id: 'virustotal', label: 'VirusTotal', icon: 'security', key: 'vt' },



            { id: 'threatfox', label: 'ThreatFox', icon: 'bug_report', key: 'abusech' },



            { id: 'malwarebazaar', label: 'MalwareBazaar', icon: 'database', key: 'abusech' },



            { id: 'yaraify', label: 'YARAify', icon: 'code', key: 'abusech' },



            { id: 'alienvault', label: 'AlienVault OTX', icon: 'sensors', key: 'otx' },



            { id: 'triage', label: 'Triage Sandbox', icon: 'code', key: 'triage' },



            { id: 'hybrid-analysis', label: 'Hybrid Analysis', icon: 'memory', key: 'ha' },



            { id: 'malshare', label: 'MalShare', icon: 'share', key: 'malshare' },



            { id: 'tip', label: 'Kaspersky TIP', icon: 'security', key: 'tip' },






            { id: 'misp', label: 'MISP Intelligence', icon: 'schema', key: 'misp', requires_api_key: true, key_required: true },









            { id: 'github', label: 'GitHub', icon: 'code', key: 'github', requires_api_key: true, optional_api_key: false, key_required: true },



            { id: 'github_repos', label: 'GitHub Threat Intel Repos', icon: 'code', key: 'github', requires_api_key: true, optional_api_key: false, key_required: true },






            { id: 'x_monitor', label: 'X Monitor', icon: 'forum', key: null },



            { id: 'cti_articles', label: 'CTI Articles', icon: 'article', key: null },



            { id: 'tweetfeed', label: 'TweetFeed', icon: 'rss_feed', key: null },
            { id: 'reputation_feeds', label: 'Reputation Feeds', icon: 'sensors', key: null },



            { id: 'malware_news', label: 'Malware.News', icon: 'newspaper', key: null },



            { id: 'rss_intel', label: 'Local RSS', icon: 'rss_feed', key: null },






            { id: 'urlhaus', label: 'URLhaus', icon: 'link_off', key: 'abusech' },



        ],



        domain: [
            { id: 'offensive_ai_intel', label: 'AOF Intelligence', icon: 'smart_toy', key: null },



            { id: 'threatcluster', label: 'ThreatCluster', icon: 'hub', key: 'threatcluster' },
            { id: 'virustotal', label: 'VirusTotal', icon: 'security', key: 'vt' },



            { id: 'dnsdumpster', label: 'DNSDumpster', icon: 'account_tree', key: 'dnsdumpster', requires_api_key: true, key_required: true },



            { id: 'threatfox', label: 'ThreatFox', icon: 'bug_report', key: 'abusech' },



            { id: 'alienvault', label: 'AlienVault OTX', icon: 'sensors', key: 'otx' },



            { id: 'urlscan', label: 'URLScan.io', icon: 'query_stats', key: 'urlscan', requires_api_key: true, key_required: true },



            { id: 'reputation_feeds', label: 'Reputation Feeds', icon: 'sensors', key: null },
            { id: 'c2_exposure', label: 'C2 & Attack Tool Exposure', icon: 'cell_tower', key: null },



            { id: 'tip', label: 'Kaspersky TIP', icon: 'security', key: 'tip' },






            { id: 'hybrid-analysis', label: 'Hybrid Analysis', icon: 'memory', key: 'ha' },



            { id: 'orkl', label: 'ORKL CTI', icon: 'menu_book', key: null },



            { id: 'silentpush', label: 'Silent Push', icon: 'visibility_off', key: 'silentpush', requires_api_key: true, key_required: true },



            { id: 'driftnet', label: 'Driftnet', icon: 'lan', key: 'driftnet', requires_api_key: true, key_required: true },



            { id: 'pulsedive', label: 'Pulsedive', icon: 'waves', key: 'pulsedive', requires_api_key: false, optional_api_key: true },



            { id: 'validin', label: 'Validin', icon: 'security', key: 'validin', requires_api_key: true, key_required: true },



            { id: 'etugen', label: 'Etugen', icon: 'track_changes', key: 'etugen', requires_api_key: true, key_required: true },



            { id: 'archive', label: 'Internet Archive', icon: 'account_balance', key: null },



            { id: 'malware_news', label: 'Malware.News', icon: 'newspaper', key: null },



            { id: 'rss_intel', label: 'Local RSS', icon: 'rss_feed', key: null },






            { id: 'leakix', label: 'LeakIX', icon: 'visibility', key: 'leakix' },



            { id: 'openphish', label: 'OpenPhish', icon: 'phishing', key: null },
            { id: 'netapi', label: 'NetAPI', icon: 'radar', key: 'netapi', requires_api_key: false, optional_api_key: true },



            { id: 'commoncrawl', label: 'Common Crawl', icon: 'inventory_2', key: null },



            { id: 'triage', label: 'Triage Sandbox', icon: 'code', key: 'triage' },



            { id: 'rwlive', label: 'Ransomware.live', icon: 'monitoring', key: 'rwlive', requires_api_key: false, optional_api_key: true },



            { id: 'misp', label: 'MISP Intelligence', icon: 'schema', key: 'misp', requires_api_key: true, key_required: true },







            { id: 'netlas', label: 'Netlas', icon: 'language', key: 'netlas', requires_api_key: false, optional_api_key: true },

            { id: 'zoomeye', label: 'ZoomEye', icon: 'travel_explore', key: 'zoomeye', requires_api_key: true, key_required: true },











            { id: 'x_monitor', label: 'X Monitor', icon: 'forum', key: null },



            { id: 'cti_articles', label: 'CTI Articles', icon: 'article', key: null },



            { id: 'crtsh', label: 'crt.sh', icon: 'workspace_premium', key: null },



            { id: 'phishstats', label: 'PhishStats', icon: 'phishing', key: 'phishstats', requires_api_key: false, optional_api_key: true },



            { id: 'sans', label: 'SANS ISC', icon: 'security', key: null },
            { id: 'tweetfeed', label: 'TweetFeed', icon: 'rss_feed', key: null },



        ],



        ip: [
            { id: 'offensive_ai_intel', label: 'AOF Intelligence', icon: 'smart_toy', key: null },



            { id: 'threatcluster', label: 'ThreatCluster', icon: 'hub', key: 'threatcluster' },
            { id: 'virustotal', label: 'VirusTotal', icon: 'security', key: 'vt' },



            { id: 'abuseipdb', label: 'AbuseIPDB', icon: 'groups', key: 'abuseipdb' },







            { id: 'threatfox', label: 'ThreatFox', icon: 'bug_report', key: 'abusech' },



            { id: 'alienvault', label: 'AlienVault OTX', icon: 'sensors', key: 'otx' },



            { id: 'threatbook', label: 'ThreatBook Community', icon: 'menu_book', key: 'threatbook' },



            { id: 'urlscan', label: 'URLScan.io', icon: 'query_stats', key: 'urlscan', requires_api_key: true, key_required: true },



            { id: 'reputation_feeds', label: 'Reputation Feeds', icon: 'sensors', key: null },
            { id: 'c2_exposure', label: 'C2 & Attack Tool Exposure', icon: 'cell_tower', key: null },



            { id: 'tip', label: 'Kaspersky TIP', icon: 'security', key: 'tip' },






            { id: 'hybrid-analysis', label: 'Hybrid Analysis', icon: 'memory', key: 'ha' },






            { id: 'misp', label: 'MISP Intelligence', icon: 'schema', key: 'misp', requires_api_key: true, key_required: true },



            { id: 'orkl', label: 'ORKL CTI', icon: 'menu_book', key: null },



            { id: 'shodan', label: 'Shodan', icon: 'language', key: 'shodan', requires_api_key: false, optional_api_key: true },



            { id: 'censys', label: 'Censys', icon: 'travel_explore', key: 'censys', requires_api_key: true, key_required: true },

            { id: 'netlas', label: 'Netlas', icon: 'language', key: 'netlas', requires_api_key: false, optional_api_key: true },

            { id: 'zoomeye', label: 'ZoomEye', icon: 'travel_explore', key: 'zoomeye', requires_api_key: true, key_required: true },



            { id: 'silentpush', label: 'Silent Push', icon: 'visibility_off', key: 'silentpush', requires_api_key: true, key_required: true },



            { id: 'driftnet', label: 'Driftnet', icon: 'lan', key: 'driftnet', requires_api_key: true, key_required: true },



            { id: 'pulsedive', label: 'Pulsedive', icon: 'waves', key: 'pulsedive', requires_api_key: false, optional_api_key: true },



            { id: 'validin', label: 'Validin', icon: 'security', key: 'validin', requires_api_key: true, key_required: true },



            { id: 'etugen', label: 'Etugen', icon: 'track_changes', key: 'etugen', requires_api_key: true, key_required: true },



            { id: 'malware_news', label: 'Malware.News', icon: 'newspaper', key: null },



            { id: 'rss_intel', label: 'Local RSS', icon: 'rss_feed', key: null },






            { id: 'greynoise', label: 'GreyNoise', icon: 'bolt', key: 'greynoise', requires_api_key: false, optional_api_key: true },
            { id: 'netapi', label: 'NetAPI', icon: 'radar', key: 'netapi', requires_api_key: false, optional_api_key: true },



            { id: 'ripe', label: 'RIPEstat', icon: 'lan', key: null },



            { id: 'leakix', label: 'LeakIX', icon: 'visibility', key: 'leakix' },



            { id: 'sans', label: 'SANS ISC', icon: 'security', key: null },



            { id: 'triage', label: 'Triage Sandbox', icon: 'code', key: 'triage' },





            { id: 'phishstats', label: 'PhishStats', icon: 'phishing', key: 'phishstats', requires_api_key: false, optional_api_key: true },






            { id: 'x_monitor', label: 'X Monitor', icon: 'forum', key: null },



            { id: 'cti_articles', label: 'CTI Articles', icon: 'article', key: null },



            { id: 'tweetfeed', label: 'TweetFeed', icon: 'rss_feed', key: null },



        ],



        url: [
            { id: 'offensive_ai_intel', label: 'AOF Intelligence', icon: 'smart_toy', key: null },



            { id: 'virustotal', label: 'VirusTotal', icon: 'security', key: 'vt' },



            { id: 'threatfox', label: 'ThreatFox', icon: 'bug_report', key: 'abusech' },



            { id: 'alienvault', label: 'AlienVault OTX', icon: 'sensors', key: 'otx' },



            { id: 'urlscan', label: 'URLScan.io', icon: 'query_stats', key: 'urlscan', requires_api_key: true, key_required: true },



            { id: 'reputation_feeds', label: 'Reputation Feeds', icon: 'sensors', key: null },



            { id: 'tip', label: 'Kaspersky TIP', icon: 'security', key: 'tip' },






            { id: 'hybrid-analysis', label: 'Hybrid Analysis', icon: 'memory', key: 'ha' },



            { id: 'triage', label: 'Triage Sandbox', icon: 'code', key: 'triage' },



            { id: 'orkl', label: 'ORKL CTI', icon: 'menu_book', key: null },



            { id: 'misp', label: 'MISP Intelligence', icon: 'schema', key: 'misp', requires_api_key: true, key_required: true },



            { id: 'pulsedive', label: 'Pulsedive', icon: 'waves', key: 'pulsedive', requires_api_key: false, optional_api_key: true },



            { id: 'archive', label: 'Internet Archive', icon: 'account_balance', key: null },



            { id: 'malware_news', label: 'Malware.News', icon: 'newspaper', key: null },



            { id: 'urlhaus', label: 'URLhaus', icon: 'link_off', key: 'abusech' },



            { id: 'phishstats', label: 'PhishStats', icon: 'phishing', key: 'phishstats', requires_api_key: false, optional_api_key: true },



            { id: 'openphish', label: 'OpenPhish', icon: 'phishing', key: null },
            { id: 'netapi', label: 'NetAPI', icon: 'radar', key: 'netapi', requires_api_key: false, optional_api_key: true },



            { id: 'github', label: 'GitHub', icon: 'code', key: 'github', requires_api_key: true, optional_api_key: false, key_required: true },






            { id: 'x_monitor', label: 'X Monitor', icon: 'forum', key: null },



            { id: 'cti_articles', label: 'CTI Articles', icon: 'article', key: null },



            { id: 'rss_intel', label: 'Local RSS', icon: 'rss_feed', key: null },



            { id: 'tweetfeed', label: 'TweetFeed', icon: 'rss_feed', key: null },



        ],



        keyword: [
            { id: 'offensive_ai_intel', label: 'AOF Intelligence', icon: 'smart_toy', key: null },



            { id: 'yara_forge', label: 'Local Yara Rules', icon: 'code', key: null },







            { id: 'threatfox', label: 'ThreatFox', icon: 'bug_report', key: 'abusech' },



            { id: 'malwarebazaar', label: 'MalwareBazaar', icon: 'database', key: 'abusech' },



            { id: 'malshare', label: 'MalShare', icon: 'share', key: 'malshare' },



            { id: 'yaraify', label: 'YARAify', icon: 'code', key: 'abusech' },



            { id: 'alienvault', label: 'AlienVault OTX', icon: 'sensors', key: 'otx' },



            { id: 'triage', label: 'Triage Sandbox', icon: 'code', key: 'triage' },



            { id: 'tip', label: 'Kaspersky TIP', icon: 'security', key: 'tip' },






            { id: 'urlscan', label: 'URLScan.io', icon: 'query_stats', key: 'urlscan', requires_api_key: true, key_required: true },






            { id: 'hybrid-analysis', label: 'Hybrid Analysis', icon: 'memory', key: 'ha' },



            { id: 'ransomlook', label: 'RansomLook', icon: 'manage_search', key: null },
            { id: 'netapi', label: 'NetAPI', icon: 'radar', key: 'netapi', requires_api_key: false, optional_api_key: true },



            { id: 'rwlive', label: 'Ransomware.live', icon: 'monitoring', key: 'rwlive', requires_api_key: false, optional_api_key: true },



            { id: 'misp_galaxy', label: 'MISP Galaxy', icon: 'bolt', key: null },



            { id: 'threat_actor_knowledge', label: 'Threat Actor', icon: 'groups', key: null },



            { id: 'malware_tools_knowledge', label: 'Malware & Tools', icon: 'build', key: null },






            { id: 'vulnerability_intel', label: 'Vulnerability Intelligence', icon: 'bug_report', key: null },



            { id: 'x_monitor', label: 'X Monitor', icon: 'forum', key: null },



            { id: 'threatactorusernames', label: 'ThreatActorUsernames', icon: 'person_search', key: null },
            { id: 'orkl', label: 'ORKL CTI', icon: 'menu_book', key: null },



            { id: 'pulsedive', label: 'Pulsedive', icon: 'waves', key: 'pulsedive', requires_api_key: false, optional_api_key: true },






            { id: 'github', label: 'GitHub', icon: 'code', key: 'github', requires_api_key: true, optional_api_key: false, key_required: true },



            { id: 'github_repos', label: 'GitHub Threat Intel Repos', icon: 'code', key: 'github', requires_api_key: true, optional_api_key: false, key_required: true },



            { id: 'malware_news', label: 'Malware.News', icon: 'newspaper', key: null },



            { id: 'rss_intel', label: 'Local RSS', icon: 'rss_feed', key: null },



            { id: 'cti_articles', label: 'CTI Articles', icon: 'article', key: null },



        ],



        infra: [
            { id: 'offensive_ai_intel', label: 'AOF Intelligence', icon: 'smart_toy', key: null },
            { id: 'virustotal', label: 'VirusTotal', icon: 'security', key: 'vt' },



            { id: 'shodan', label: 'Shodan', icon: 'language', key: 'shodan', requires_api_key: false, optional_api_key: true },



            { id: 'censys', label: 'Censys', icon: 'travel_explore', key: 'censys', requires_api_key: true, key_required: true },

            { id: 'netlas', label: 'Netlas', icon: 'language', key: 'netlas', requires_api_key: false, optional_api_key: true },



            { id: 'silentpush', label: 'Silent Push', icon: 'visibility_off', key: 'silentpush', requires_api_key: true, key_required: true },



            { id: 'driftnet', label: 'Driftnet', icon: 'lan', key: 'driftnet', requires_api_key: true, key_required: true },



            { id: 'pulsedive', label: 'Pulsedive', icon: 'waves', key: 'pulsedive', requires_api_key: false, optional_api_key: true },



            { id: 'validin', label: 'Validin', icon: 'security', key: 'validin', requires_api_key: true, key_required: true },



            { id: 'etugen', label: 'Etugen', icon: 'track_changes', key: 'etugen', requires_api_key: true, key_required: true },



            { id: 'fofa', label: 'FOFA', icon: 'travel_explore', key: 'fofa' },



            { id: 'hybrid-analysis', label: 'Hybrid Analysis', icon: 'memory', key: 'ha' },



            { id: 'abuseipdb', label: 'AbuseIPDB', icon: 'groups', key: 'abuseipdb' },



            { id: 'urlscan', label: 'URLScan.io', icon: 'query_stats', key: 'urlscan', requires_api_key: true, key_required: true },






            { id: 'dnsdumpster', label: 'DNSDumpster', icon: 'account_tree', key: 'dnsdumpster', requires_api_key: true, key_required: true },



            { id: 'greynoise', label: 'GreyNoise', icon: 'bolt', key: 'greynoise', requires_api_key: false, optional_api_key: true },
            { id: 'netapi', label: 'NetAPI', icon: 'radar', key: 'netapi', requires_api_key: false, optional_api_key: true },



            { id: 'ripe', label: 'RIPEstat', icon: 'lan', key: null },



            { id: 'crtsh', label: 'crt.sh', icon: 'workspace_premium', key: null },



        ]



    };







    let SOURCES_BY_TAB = FALLBACK_SOURCES_BY_TAB;







    const hasApiKey = (keyName) => {



        if (keyName === null || keyName === undefined) return true;



        if (KEY_STORE[keyName]) return !!KEY_STORE[keyName]();



        return !!localStorage.getItem(`ioc_${keyName}_key`);



    };







    /** Which key a lookup would use: of this browser, the account or the server. The page shows it, the lookup itself decides on the server. */
    const sourceKey = (src) => window.MantisApiKeysUI?.keyState(src.key, src.server_key ? { server: true } : {})
        || { usable: hasApiKey(src.key) || !!src.server_key, status: 'ready', source: hasApiKey(src.key) ? 'browser' : null, note: null, text: 'API key required. Add it in Settings, API Keys.' };

    const hasSourceAccess = (src) => {
        if (!src) return false;
        if (!src.key || sourceKey(src).usable) return true;
        // Optional-key providers that work without any key stay open
        // (Pulsedive, GitHub); the rest lock until a key exists somewhere.
        return !src.key_required && (src.requires_api_key === false || src.optional_api_key);
    };

    const applySourceMetadata = (tabs) => {



        if (!tabs || typeof tabs !== 'object') return false;



        const next = {};



        let valid = false;



        for (const [tab, list] of Object.entries(tabs)) {



            if (!Array.isArray(list) || list.length === 0) continue;



            const mapped = list.filter(s => s && s.id).map(s => ({



                id: s.id,



                label: s.label || s.id,



                icon: s.icon || 'hub',



                key: s.key === undefined ? null : s.key,



                requires_api_key: s.requires_api_key !== undefined ? !!s.requires_api_key : undefined,



                optional_api_key: !!s.optional_api_key,



                key_required: !!s.key_required,



                server_key: !!s.server_key



            }));



            if (mapped.length > 0) {



                next[tab] = mapped;



                valid = true;



            }



        }



        if (!valid) return false;



        SOURCES_BY_TAB = next;
        window.MantisUtils.setAiConfirmed(Object.values(tabs).flat().filter(s => s?.ai_confirmed).flatMap(s => [s.id, s.label]));
        window.MantisUtils.setExportAllowed(Object.values(tabs).flat().filter(s => s?.export_allowed).flatMap(s => [s.id, s.label]));
        renderSourceSelector();
        return true;



    };







    fetch('/api/meta/sources')



        .then(resp => (resp.ok ? resp.json() : null))



        .then(tabs => { if (tabs) applySourceMetadata(tabs); })



        .catch(() => { /* keep hard-coded fallback */ });







    const SOURCE_CATEGORY = {



        virustotal: 'ioc',



        threatfox: 'ioc',



        malwarebazaar: 'malware',



        yaraify: 'malware',



        alienvault: 'ioc',



        triage: 'malware',



        tip: 'ioc',






        circl: 'hash',



        'hybrid-analysis': 'sandbox_intelligence',



        malshare: 'malware',



        abuseipdb: 'ip_reputation',



        threatbook: 'ip_intelligence',



        shodan: 'infrastructure',



        censys: 'infrastructure',

        netlas: 'infrastructure',

        zoomeye: 'infrastructure',



        silentpush: 'infrastructure',



        driftnet: 'infrastructure',



        validin: 'infrastructure',



        etugen: 'infrastructure',



        fofa: 'infrastructure',



        dnsdumpster: 'infrastructure',



        urlscan: 'web_infrastructure',



        ransomlook: 'ransomware',



        rwlive: 'ransomware',



        orkl: 'cti_document',



        github: 'osint',



        github_repos: 'osint',






        tweetfeed: 'social_ioc_intelligence',



        malware_news: 'osint',



        rss_intel: 'osint',



        cti_articles: 'local_articles',






        urlhaus: 'malware',



        greynoise: 'infrastructure',



        crtsh: 'infrastructure',



        ripe: 'infrastructure',



        leakix: 'infrastructure',



        phishstats: 'phishing',



        openphish: 'phishing',



        commoncrawl: 'historical',



        sans: 'infrastructure',



        archive: 'historical',



        misp: 'threat_intelligence',



        misp_galaxy: 'knowledge_base',



        threat_actor_knowledge: 'knowledge_base',



        malware_tools_knowledge: 'knowledge_base',






        vulnerability_intel: 'vulnerability',



        x_monitor: 'social_intelligence',



        yara_forge: 'local_rules',



    };



    window.SOURCE_CATEGORY = SOURCE_CATEGORY;

const KEY_STORE = {



        vt: () => localStorage.getItem('ioc_vt_key') || '',



        abusech: () => localStorage.getItem('ioc_abusech_key') || '',



        malshare: () => localStorage.getItem('ioc_malshare_key') || '',



        otx: () => localStorage.getItem('ioc_otx_key') || '',



        triage: () => localStorage.getItem('ioc_triage_key') || '',



        tip: () => localStorage.getItem('ioc_tip_key') || '',






        rwlive: () => localStorage.getItem('ioc_rwlive_key') || '',



        threatbook: () => localStorage.getItem('ioc_threatbook_key') || '',



        silentpush: () => localStorage.getItem('ioc_silentpush_key') || '',



        fofa: () => localStorage.getItem('ioc_fofa_key') || '',

        zoomeye: () => localStorage.getItem('ioc_zoomeye_key') || '',



        validin: () => localStorage.getItem('ioc_validin_key') || '',



        pulsedive: () => localStorage.getItem('ioc_pulsedive_key') || '',



        driftnet: () => localStorage.getItem('ioc_driftnet_key') || '',



        urlscan: () => localStorage.getItem('ioc_urlscan_key') || '',



        ha: () => localStorage.getItem('ioc_ha_key') || '',



        shodan: () => localStorage.getItem('ioc_shodan_key') || '',



        censys: () => localStorage.getItem('ioc_censys_key') || '',

        netlas: () => localStorage.getItem('ioc_netlas_key') || '',



        etugen: () => localStorage.getItem('ioc_etugen_key') || '',






        github: () => localStorage.getItem('ioc_github_key') || '',



        dnsdumpster: () => localStorage.getItem('ioc_dnsdumpster_key') || '',



        abuseipdb: () => localStorage.getItem('ioc_abuseipdb_key') || '',
        threatcluster: () => localStorage.getItem('ioc_threatcluster_key') || '',
        netapi: () => localStorage.getItem('ioc_netapi_key') || '',



        greynoise: () => localStorage.getItem('ioc_greynoise_key') || '',



        leakix: () => localStorage.getItem('ioc_leakix_key') || '',



        phishstats: () => localStorage.getItem('ioc_phishstats_key') || '',



        ransomlook: () => localStorage.getItem('ioc_ransomlook_key') || '',



        misp: () => {



            const key = localStorage.getItem('ioc_misp_key') || '';



            const url = localStorage.getItem('ioc_misp_url') || '';



            return key && url ? key : '';



        }



    };



    window.KEY_STORE = KEY_STORE;







    const updateTabLocks = () => {



        if (currentTab === 'ta') window.KnowledgeBase?.refresh();
    };



    window.updateTabLocks = updateTabLocks;
    // The keys of the account and of the server are known only after the server answered.
    document.addEventListener('mantis:key-status', () => { renderSourceSelector(); updateTabLocks(); });



    updateTabLocks();







    const getAllUniqueSources = () => {



        const tabs = ['hash', 'domain', 'ip', 'url', 'keyword', 'infra'];



        const seen = new Set();



        const unique = [];



        tabs.forEach(tabKey => {



            const list = SOURCES_BY_TAB[tabKey] || [];



            list.forEach(src => {



                if (!seen.has(src.id)) {



                    seen.add(src.id);



                    unique.push(src);



                }



            });



        });



        return unique;



    };







    const SOURCE_GROUPS = [
        ['IOC reputation & feeds', ['virustotal', 'threatfox', 'alienvault', 'reputation_feeds', 'pulsedive', 'threatbook', 'abuseipdb', 'greynoise', 'sans']],
        ['Malware, sandboxes & YARA', ['malwarebazaar', 'malshare', 'triage', 'hybrid-analysis', 'yaraify', 'yara_forge', 'malware_tools_knowledge']],
        ['Threat intelligence platforms', ['offensive_ai_intel', 'crowdstrike_intel', 'recorded_future_intel', 'threatcluster', 'tip', 'misp', 'misp_galaxy']],
        ['Threat actors & ransomware', ['threat_actor_knowledge', 'threatactorusernames', 'rwlive', 'ransomlook']],
        ['Reports, social & repositories', ['cti_articles', 'orkl', 'malware_news', 'rss_intel', 'x_monitor', 'tweetfeed', 'github_repos', 'github', 'vulnerability_intel']],
        ['Infrastructure & internet exposure', ['c2_exposure', 'netapi', 'dnsdumpster', 'crtsh', 'ripe', 'silentpush', 'validin', 'driftnet', 'etugen', 'shodan', 'censys', 'netlas', 'zoomeye', 'fofa', 'leakix']],
        ['URL, phishing & web history', ['urlscan', 'urlhaus', 'phishstats', 'openphish', 'archive', 'commoncrawl']]
    ];
    const findSource = id => getAllUniqueSources().find(src => src.id === id);
    const sourceLabel = id => findSource(id)?.label || IocSearch.runFor(document.getElementById('result-item-0'))?.sources.get(id)?.label || { threatminer: 'ThreatMiner', cb: 'CyberBriefing', twitter: 'Twitter/X' }[id] || id; // retired sources of saved lookups
    /** Lookup type the source list is shown for, or '' before one is known. */
    const sourceLookupType = () => (SOURCES_BY_TAB[currentTab] ? currentTab : '');

    const renderSourceSelector = () => {
        const container = document.getElementById('source-checkboxes');
        if (!container) return;
        container.innerHTML = '';
        const type = sourceLookupType(), off = IocSearch.sourcesOff();
        const compatible = new Set((SOURCES_BY_TAB[type] || []).map(src => src.id));
        const sources = new Map(getAllUniqueSources().map(src => [src.id, src]));
        const addGroup = (name, ids) => {
            const group = document.createElement('fieldset');
            group.innerHTML = `<legend>${window.MantisUtils.escapeHtml(name)}</legend>`;
            for (const id of ids) {
                const src = sources.get(id);
                if (!src) continue;
                sources.delete(id);
                const access = hasSourceAccess(src), fits = !type || compatible.has(id);
                const key = src.key ? sourceKey(src) : null, broken = key && (key.status === 'unreadable_key' || key.status === 'missing_config' || ['rejected', 'no_permission'].includes(key.note?.problem));
                const note = !access ? key.text
                    : !fits ? `Does not support ${IocSearch.typeLabel(type)} lookups. Your selection is kept for other types.`
                        : !key ? '' : key.usable || key.status === 'unreadable_key' ? key.text : 'Works without an API key. A key can add more data.';
                const pill = document.createElement('label');
                pill.className = `source-pill${access && !off.has(id) ? ' is-checked' : ''}${access ? '' : ' is-disabled'}${fits ? '' : ' is-incompatible'}`;
                pill.title = note ? `${src.label}: ${note}` : src.label;
                pill.innerHTML = `<input type="checkbox" data-source="${window.MantisUtils.escapeHtml(id)}"${access && !off.has(id) ? ' checked' : ''}${access ? '' : ' disabled'}>
                    <i class="material-symbols-outlined" aria-hidden="true">${window.MantisUtils.escapeHtml(src.icon)}</i><span>${window.MantisUtils.escapeHtml(src.label)}</span>
                    ${access ? '' : '<i class="material-symbols-outlined" aria-hidden="true">lock</i>'}${access && broken ? '<i class="material-symbols-outlined source-key-warning" aria-hidden="true">warning</i>' : ''}${note && (!access || !fits || broken) ? `<span class="visually-hidden">${window.MantisUtils.escapeHtml(note)}</span>` : ''}`;
                group.appendChild(pill);
            }
            if (group.querySelector('.source-pill')) container.appendChild(group);
        };
        for (const [name, ids] of SOURCE_GROUPS) addGroup(name, ids);
        addGroup('Other sources', [...sources.keys()]);
        refreshSourcePicker();
    };

    /** Switched-on sources that MANTIS has access to; with a type, only those that support it. */
    const getSelectedSources = (type = '') => {
        const off = IocSearch.sourcesOff();
        return (type ? SOURCES_BY_TAB[type] || [] : getAllUniqueSources()).filter(src => hasSourceAccess(src) && !off.has(src.id)).map(src => src.id);
    };


    const normalizeDomainInput = (value) => {



        const raw = String(value || '').trim();



        if (!raw) return '';



        try {



            const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `http://${raw}`);



            // Chromium percent-encodes spaces in hosts instead of rejecting them; treat that as invalid input.
            if (url.hostname.includes('%')) throw new Error('invalid host');
            return (url.hostname || raw).toLowerCase().replace(/\.$/, '');



        } catch {



            return raw.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0].replace(/:\d+$/, '').toLowerCase().replace(/\.$/, '');



        }



    };







    const normalizeIpInput = (value) => {



        const raw = String(value || '').trim();



        if (!raw) return '';



        const cleanHost = (host) => String(host || '').trim().replace(/^\[/, '').replace(/\]$/, '').split('%')[0];



        const candidates = [cleanHost(raw)];



        try {



            const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `http://${raw}`);



            candidates.push(cleanHost(url.hostname));



        } catch {



            const host = raw.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0];



            candidates.push(cleanHost(host.replace(/:\d+$/, '')));



        }



        const ipv4Pattern = /^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;



        const ipv6Pattern = /^[0-9a-f:.]+$/i;



        return candidates.find(candidate => ipv4Pattern.test(candidate) || (candidate.includes(':') && ipv6Pattern.test(candidate))) || cleanHost(raw);



    };







    const normalizeUrlInput = (value) => {



        const raw = String(value || '').trim();



        if (!raw) return '';



        try {



            const url = new URL(raw);



            if (!/^https?:$/i.test(url.protocol) || !url.hostname || url.hostname.includes('%')) return raw;



            url.protocol = url.protocol.toLowerCase();



            url.hostname = url.hostname.toLowerCase().replace(/\.$/, '');



            if (!url.pathname) url.pathname = '/';



            return url.toString();



        } catch {



            return raw;



        }



    };







    // With a filter typed in, both buttons act on the sources that are shown.
    [['btn-sources-all', true], ['btn-sources-none', false]].forEach(([id, on]) => document.getElementById(id)?.addEventListener('click', () => {
        const boxes = [...sourceList.querySelectorAll('.source-pill:not([hidden]) input:not(:disabled)')];
        boxes.forEach(cb => { cb.checked = on; });
        IocSearch.setSources(boxes.map(cb => cb.dataset.source), on);
        refreshSourcePicker();
    }));

    const sourceList = document.getElementById('source-checkboxes');
    const sourceFilter = document.getElementById('ioc-source-filter');
    const sourceCount = document.getElementById('ioc-source-count');

    function refreshSourcePicker() {
        const filter = sourceFilter.value.trim().toLowerCase();
        sourceList.querySelectorAll('.source-pill').forEach(pill => {
            pill.hidden = !pill.querySelector('span').textContent.toLowerCase().includes(filter);
            pill.classList.toggle('is-checked', pill.querySelector('input').checked);
        });
        sourceList.querySelectorAll('fieldset').forEach(group => { group.hidden = !group.querySelector('.source-pill:not([hidden])'); });
        const type = sourceLookupType(), selected = getSelectedSources().length;
        sourceCount.textContent = `${selected} selected${type ? `, ${getSelectedSources(type).length} support ${IocSearch.typeLabel(type)}` : ''}`;
    }
    sourceList.addEventListener('change', event => {
        IocSearch.setSources([event.target.dataset.source], event.target.checked);
        refreshSourcePicker();
    });
    sourceFilter.addEventListener('input', refreshSourcePicker);

    const iocTypePicker = document.getElementById('ioc-type-picker');
    const iocTypeTrigger = iocTypePicker.querySelector('summary');

    iocTypePicker.addEventListener('click', event => {
        if (!event.target.closest('.ioc-tab')) return;
        iocTypePicker.open = false;
        iocTypeTrigger.focus();
    });
    document.addEventListener('click', event => {
        if (iocTypePicker.open && !iocTypePicker.contains(event.target)) iocTypePicker.open = false;
    });
    iocTypePicker.addEventListener('focusout', event => {
        if (event.relatedTarget && !iocTypePicker.contains(event.relatedTarget)) iocTypePicker.open = false;
    });
    iocTypePicker.addEventListener('keydown', event => {
        if (!iocTypePicker.open || event.key !== 'Escape') return;
        event.preventDefault();
        iocTypePicker.open = false;
        iocTypeTrigger.focus();
    });

    renderSourceSelector(); // initial render






    // Initialize IOC tab bar UI (sets placeholder + active pill state)



    if (typeof updateIocTabUI === 'function') updateIocTabUI();







    function detachResultsNavigationObserver() {



        visibleResults.clear();



        scrollObserver.disconnect();



    }







    function hideResultsNavigation(clearNav = false) {



        detachResultsNavigationObserver();



        if (clearNav) activeSourceTabs.clear();



    }







    function restoreResultsNavigation(showNav = false) {



        detachResultsNavigationObserver();



        activeSourceTabs.clear();







        const wrappers = Array.from(document.querySelectorAll('.results-container > div[id^="result-item-"]'));



        wrappers.forEach(wrapper => {



            const match = wrapper.id.match(/^result-item-(\d+)$/);



            if (!match) return;



            if (wrapper.dataset.activeSource) activeSourceTabs.set(match[1], wrapper.dataset.activeSource);
            rebuildResultSubNav(Number(match[1]), wrapper);



            scrollObserver.observe(wrapper);



        });







    }







    const createTabCache = () => ({ input: '', resultNodes: null, showSave: 'none', currResults: null, keywordType: 'all' });



    const tabCaches = {



        'auto': createTabCache(),



        'hash': createTabCache(),



        'domain': createTabCache(),



        'ip': createTabCache(),



        'url': createTabCache(),



        'keyword': createTabCache(),



        'infra': createTabCache(),



        'ransomware': createTabCache(),



        'ta': createTabCache(),



        'mwtools': createTabCache()



    };







    let lastIocCacheType = 'auto';

    function saveCurrentTabState() {



        if (!currentTab || !tabCaches[currentTab]) return;



        if (['auto', 'hash', 'domain', 'ip', 'url', 'keyword'].includes(currentTab)) lastIocCacheType = currentTab;
        tabCaches[currentTab].input = inputField.value;



        tabCaches[currentTab].resultNodes = [...resultsContainer.childNodes];



        tabCaches[currentTab].showSave = saveBtn.style.display;



        tabCaches[currentTab].currResults = currentResults;



        tabCaches[currentTab].keywordType = activeKeywordType;



    }







    let mantisAiPageBound = false;







    function updateMantisAiPageContext() {



        const el = document.getElementById('mantis-ai-context-text');



        if (!el) return;



        const query = inputField ? inputField.value.trim() : '';



        const title = tabTitle ? tabTitle.textContent : '';



        const resultCount = Array.isArray(currentResults) ? currentResults.length : (currentResults ? 1 : 0);



        const parts = [



            title || currentTab || '',



            query ? `Query: ${query}` : '',



            resultCount ? `${resultCount} result${resultCount === 1 ? '' : 's'} loaded` : 'No active evidence loaded'



        ].filter(Boolean);



        el.textContent = parts.join(' - ');



    }







    function mantisAiSelectedSearchKind() {



        return document.querySelector('#mantis-ai-search-tabs button.active')?.dataset.aiSearchKind || 'auto';



    }







    async function runMantisAiSearch() {



        const input = document.getElementById('mantis-ai-search-input');



        const raw = (input?.value || '').trim();



        if (!raw) {



            showNotification('Enter an indicator or search term first.');



            return;



        }



        const lines = raw.split(/\r?\n/).map(x => x.trim()).filter(Boolean);



        let kind = mantisAiSelectedSearchKind();



        if (kind === 'auto') {



            const detected = lines.map(line => detectIocType(line));



            const unique = [...new Set(detected)];



            kind = unique.length === 1 ? unique[0] : 'keyword';



            if (unique.length > 1) showNotification('Mixed indicator types routed through keyword search.');



        }



        if (!['hash', 'domain', 'ip', 'url', 'keyword', 'infra'].includes(kind)) kind = 'keyword';



        // Route IOC types through unified IOC search view



        const _IOC_AI_TYPES = ['hash', 'domain', 'ip', 'url', 'keyword'];



        if (_IOC_AI_TYPES.includes(kind) && typeof switchToIocSearch === 'function') {



            switchToIocSearch(kind);



        } else {



            const nav = document.querySelector(`.nav-item[data-tab="${kind}"]`);



            if (nav) nav.click();



        }



        await new Promise(resolve => setTimeout(resolve, 90));







        if (lines.length > 1 && typeof showNotification === 'function') {



            showNotification('Multiple values are no longer supported. Searching the first value only.');



        }



        if (inputField) {



            inputField.value = lines[0] || raw;



        }






        await performSearch();







        const shouldOpenPanel = document.getElementById('mantis-ai-auto-panel')?.checked;



        if (shouldOpenPanel && window.mantisAI?.openPanel) window.mantisAI.openPanel();



        if (document.getElementById('mantis-ai-auto-summary')?.checked && window.mantisAI?.summarize) {



            await new Promise(resolve => setTimeout(resolve, 180));



            window.mantisAI.summarize();



        }



        if (document.getElementById('mantis-ai-auto-pivots')?.checked && window.mantisAI?.recommendPivots) {



            setTimeout(() => window.mantisAI.recommendPivots(), 900);



        }



    }







    // ---------------- X Monitor ----------------



    // Tab Logic



    navItems.forEach(item => {



        item.addEventListener('click', (e) => {



            const requestedTab = item.dataset.tab;



            // Save current state before switching



            if (!currentViewIsAuxiliary) saveCurrentTabState();



            currentViewIsAuxiliary = false;







            if (settingsBtn) settingsBtn.classList.remove('active');



            if (settingsFooter && requestedTab !== 'tg-auth-settings') settingsFooter.classList.remove('settings-expanded');



            settingsNavItems.forEach(item => item.classList.remove('active'));



            currentTab = requestedTab;



            setActiveNavigation(currentTab, item);



            saveNavState(currentTab, item);



            syncSidebarRevealButton();







            // Restore main UI visibility in case we are coming from settings



            if (settingsView) settingsView.style.display = 'none';



            const galaxyPane = document.getElementById('galaxy-pane');



            hideAuxiliaryPanes();



            const contentHeader = document.querySelector('.content-header');



            if (contentHeader) contentHeader.style.display = 'flex';







            if (currentTab === 'home') {



                showHomePage();



                return;



            }

            if (currentTab === 'ti-cases' || currentTab === 'ti-iocs') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                hideResultsNavigation();
                const pane = document.getElementById('ti-cases-pane');
                if (pane) pane.style.display = 'block';
                tabTitle.textContent = 'Case Manager';
                currentViewIsAuxiliary = true;
                window.tiCases?.open(currentTab === 'ti-cases' ? 'cases' : 'iocs');
                return;
            }







            // ── Unified IOC Search (hash/domain/ip/url/keyword via pill tabs) ──────



            if (currentTab === 'ioc-search') {






                // Show the standard search UI, hide auxiliary panes



                if (searchContainer) searchContainer.style.display = 'block';



                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'block';



                if (resultsContainer) resultsContainer.style.display = 'block';



                if (headerActions) headerActions.style.display = 'flex';



                hideAuxiliaryPanes();



                activeIocTab = 'auto';
                const iocCache = tabCaches[lastIocCacheType];
                inputField.value = iocCache?.input || '';
                lastDetectedType = inputField.value.trim() ? detectIndicatorType(inputField.value.trim()) : null;
                currentTab = lastDetectedType || 'auto';
                tabTitle.textContent = 'IOC Search';



                updateIocTabUI(lastDetectedType);



                renderSourceSelector();
                if (typeof window.syncInfraHuntVisibility === 'function') {
                    window.syncInfraHuntVisibility();
                }
                // Open the source picker on entry so the user can choose sources first.
                { const pk = document.querySelector('.ioc-source-picker'); if (pk) pk.open = !(currentTab === lastIocCacheType && iocCache?.currResults); }

                {



                    const matchingCache = currentTab === lastIocCacheType ? iocCache : null;
                    activeKeywordType = matchingCache?.keywordType || 'all';
                    currentResults = matchingCache?.currResults || null;



                    if (matchingCache?.resultNodes) {



                        resultsContainer.replaceChildren(...matchingCache.resultNodes);



                        restoreResultsNavigation(false);



                        saveBtn.style.display = matchingCache.showSave || 'inline-flex';



                    } else {



                        resultsContainer.innerHTML = '<div class="empty-state"></div>';



                        hideResultsNavigation(true);



                        saveBtn.style.display = 'none';



                    }



                }



                currentViewIsAuxiliary = false;



                return;



            }







            if (currentTab === 'todays-intel') {






                if (searchContainer) searchContainer.style.display = 'none';



                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';



                if (resultsContainer) resultsContainer.style.display = 'none';



                if (headerActions) headerActions.style.display = 'none';



                hideResultsNavigation();



                if (galaxyPane) galaxyPane.style.display = 'none';



                if (document.getElementById('cti-pane')) document.getElementById('cti-pane').style.display = 'none';



                hideYaraPanes();



                hideSimilarityPane();



                hideMantisAiPane();



                hideTgPane();



                hidePocIndexPane();



                if (document.getElementById('history-pane')) document.getElementById('history-pane').style.display = 'none';



                if (document.getElementById('todays-intel-pane')) document.getElementById('todays-intel-pane').style.display = 'block';



                tabTitle.textContent = "Today's Intelligence";



                currentViewIsAuxiliary = true;



                window.openTodaysIntel?.();



                return;



            } else if (currentTab === 'x-monitor') {






                if (searchContainer) searchContainer.style.display = 'none';



                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';



                if (resultsContainer) resultsContainer.style.display = 'none';



                if (headerActions) headerActions.style.display = 'none';



                hideResultsNavigation();



                if (galaxyPane) galaxyPane.style.display = 'none';



                if (document.getElementById('cti-pane')) document.getElementById('cti-pane').style.display = 'none';



                hideYaraPanes();



                hideSimilarityPane();



                hideMantisAiPane();



                hideTgPane();



                hidePocIndexPane();



                hideRansomwareMonitorPane();



                if (document.getElementById('history-pane')) document.getElementById('history-pane').style.display = 'none';



                if (document.getElementById('x-monitor-pane')) document.getElementById('x-monitor-pane').style.display = 'block';



                tabTitle.textContent = 'X Monitor';



                currentViewIsAuxiliary = true;



                window.openXMonitor();



                return;



            } else if (currentTab === 'breach-watcher') {






                if (searchContainer) searchContainer.style.display = 'none';



                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';



                if (resultsContainer) resultsContainer.style.display = 'none';



                if (headerActions) headerActions.style.display = 'none';



                hideResultsNavigation();



                hideAuxiliaryPanes();



                if (document.getElementById('breach-watcher-pane')) document.getElementById('breach-watcher-pane').style.display = 'block';



                tabTitle.textContent = 'Breach Monitoring';



                currentViewIsAuxiliary = true;



                window.openBreachWatcher?.();



                return;



            } else if (currentTab === 'credential-stealer') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const csPane = document.getElementById('credential-stealer-pane');
                if (csPane) csPane.style.display = 'flex';
                tabTitle.textContent = 'Stealer Intelligence';
                currentViewIsAuxiliary = true;
                if (typeof window.openCredentialStealer === 'function') window.openCredentialStealer();
                return;

            } else if (currentTab === 'diagram-draw') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                const contentHeader = document.querySelector('.content-header');
                if (contentHeader) contentHeader.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const ddPane = document.getElementById('diagram-draw-pane');
                if (ddPane) ddPane.style.display = 'flex';
                tabTitle.textContent = 'Diagram';
                currentViewIsAuxiliary = true;
                if (typeof window.openDiagramDraw === 'function') window.openDiagramDraw();
                return;

            } else if (currentTab === 'flowchart-draw') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                const contentHeader = document.querySelector('.content-header');
                if (contentHeader) contentHeader.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const fcPane = document.getElementById('flowchart-draw-pane');
                if (fcPane) fcPane.style.display = 'flex';
                tabTitle.textContent = 'Flow Chart';
                currentViewIsAuxiliary = true;
                if (typeof window.openFlowchartDraw === 'function') window.openFlowchartDraw();
                return;

            } else if (currentTab === 'mindmap-draw') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                const contentHeader = document.querySelector('.content-header');
                if (contentHeader) contentHeader.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const mmPane = document.getElementById('mindmap-draw-pane');
                if (mmPane) mmPane.style.display = 'flex';
                tabTitle.textContent = 'Mindmap';
                currentViewIsAuxiliary = true;
                if (typeof window.openMindmapDraw === 'function') window.openMindmapDraw();
                return;

            } else if (currentTab === 'chart-creator') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                const contentHeader = document.querySelector('.content-header');
                if (contentHeader) contentHeader.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const ccPane = document.getElementById('chart-creator-pane');
                if (ccPane) ccPane.style.display = 'flex';
                tabTitle.textContent = 'Chart Creator';
                currentViewIsAuxiliary = true;
                if (typeof window.openChartCreator === 'function') window.openChartCreator();
                return;

            } else if (currentTab === 'mermaid-draw') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                const contentHeader = document.querySelector('.content-header');
                if (contentHeader) contentHeader.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const mmdPane = document.getElementById('mermaid-draw-pane');
                if (mmdPane) mmdPane.style.display = 'flex';
                tabTitle.textContent = 'Mermaid Viewer';
                currentViewIsAuxiliary = true;
                if (typeof window.openMermaidDraw === 'function') window.openMermaidDraw();
                return;

            } else if (currentTab === 'mapchart-draw') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                const contentHeader = document.querySelector('.content-header');
                if (contentHeader) contentHeader.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const mapPane = document.getElementById('mapchart-draw-pane');
                if (mapPane) mapPane.style.display = 'flex';
                tabTitle.textContent = 'Map Chart';
                currentViewIsAuxiliary = true;
                if (typeof window.openMapChartDraw === 'function') window.openMapChartDraw();
                return;

            } else if (currentTab === 'markdown-draw') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                const contentHeader = document.querySelector('.content-header');
                if (contentHeader) contentHeader.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const mdPane = document.getElementById('markdown-draw-pane');
                if (mdPane) mdPane.style.display = 'flex';
                tabTitle.textContent = 'Markdown Viewer';
                currentViewIsAuxiliary = true;
                if (typeof window.openMarkdownDraw === 'function') window.openMarkdownDraw();
                return;

            } else if (currentTab === 'intel-reports') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                const contentHeader = document.querySelector('.content-header');
                if (contentHeader) contentHeader.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const irPane = document.getElementById('intel-reports-pane');
                if (irPane) irPane.style.display = 'block';
                tabTitle.textContent = 'Country & Industry Reports';
                currentViewIsAuxiliary = true;
                if (typeof window.initIntelReports === 'function') {
                    window.initIntelReports();
                }
                return;

            } else if (currentTab === 'hunting-library') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                if (contentHeader) contentHeader.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const pane = document.getElementById('hunting-library-pane');
                if (pane) pane.style.display = 'flex';
                tabTitle.textContent = 'Threat Hunting Library';
                currentViewIsAuxiliary = true;
                window.initHuntingLibrary?.();
                return;

            } else if (currentTab === 'discord-c2-dump') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                if (contentHeader) contentHeader.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const pane = document.getElementById('discord-c2-pane');
                if (pane) pane.style.display = 'block';
                tabTitle.textContent = 'Discord C2 Dump';
                currentViewIsAuxiliary = true;
                window.initDiscordC2Dump?.();
                return;

            } else if (currentTab === 'api-endpoints') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                if (contentHeader) contentHeader.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const pane = document.getElementById('api-endpoints-pane');
                if (pane) pane.style.display = 'block';
                tabTitle.textContent = 'API Endpoints';
                currentViewIsAuxiliary = true;
                window.initApiEndpoints?.();
                return;

            } else if (currentTab === 'opendir') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                const contentHeader = document.querySelector('.content-header');
                if (contentHeader) contentHeader.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const odPane = document.getElementById('opendir-pane');
                if (odPane) odPane.style.display = 'block';
                tabTitle.textContent = 'Open Directory Hunting';
                currentViewIsAuxiliary = true;
                if (typeof window.initOpenDir === 'function') {
                    window.initOpenDir();
                }
                return;

            } else if (currentTab === 'c2-hunting-catalog') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                const c2ContentHeader = document.querySelector('.content-header');
                if (c2ContentHeader) c2ContentHeader.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const catalogPane = document.getElementById('c2-hunting-catalog-pane');
                if (catalogPane) catalogPane.style.display = 'block';
                tabTitle.textContent = 'Reference Queries';
                currentViewIsAuxiliary = true;
                if (typeof window.openC2HuntingCatalog === 'function') window.openC2HuntingCatalog();
                return;
            } else if (currentTab === 'exposure-monitor') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const exposurePane = document.getElementById('exposure-monitor-pane');
                if (exposurePane) exposurePane.style.display = 'block';
                tabTitle.textContent = 'C2 & Attack Tool Exposure';
                currentViewIsAuxiliary = true;
                if (typeof window.openExposureMonitor === 'function') window.openExposureMonitor();
                return;
            } else if (currentTab === 'aem') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const aemPane = document.getElementById('aem-pane');
                if (aemPane) aemPane.style.display = 'flex';
                tabTitle.textContent = 'Exposure Management';
                currentViewIsAuxiliary = true;
                window.openAem?.();
                return;
            } else if (currentTab === 'samples-downloader') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                const downloaderPane = document.getElementById('samples-downloader-pane');
                if (downloaderPane) downloaderPane.style.display = 'block';
                tabTitle.textContent = 'Sample Downloader';
                currentViewIsAuxiliary = true;
                if (typeof openSamplesDownloader === 'function') openSamplesDownloader();
                return;
            } else if (isRansomwareTab(currentTab)) {






                if (searchContainer) searchContainer.style.display = 'none';



                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';



                if (resultsContainer) resultsContainer.style.display = 'none';



                if (headerActions) headerActions.style.display = 'none';



                hideResultsNavigation();



                if (galaxyPane) galaxyPane.style.display = 'none';



                if (document.getElementById('cti-pane')) document.getElementById('cti-pane').style.display = 'none';



                hideYaraPanes();



                hideSimilarityPane();



                hideMantisAiPane();



                hideTgPane();



                hidePocIndexPane();



                if (document.getElementById('history-pane')) document.getElementById('history-pane').style.display = 'none';



                if (document.getElementById('ransomware-monitor-pane')) document.getElementById('ransomware-monitor-pane').style.display = 'flex';



                const ransomTitles = {
                    'ransom-overview': 'Ransomware Intelligence',
                    'ransom-victims': 'Ransomware Intelligence · Recent Victims',
                    'ransom-groups': 'Ransomware Intelligence · Ransomware Groups',
                    'ransom-trends': 'Ransomware Intelligence · Activity & Trends',
                    'ransom-regions': 'Ransomware Intelligence · Regions & Countries',
                    'ransom-notes': 'Ransomware Intelligence · Ransom Notes',
                    'ransom-crypto': 'Ransomware Intelligence · Crypto Wallets'
                };
                tabTitle.textContent = ransomTitles[currentTab] || 'Ransomware Intelligence';



                currentViewIsAuxiliary = true;



                window.openRansomwareTab?.(currentTab);



                return;



            } else if (currentTab === 'ta' || currentTab === 'mwtools') {



                // MISP Galaxy browser (Threat Actor subtabs + Malware & Tools).






                if (searchContainer) searchContainer.style.display = 'none';



                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';



                if (resultsContainer) resultsContainer.style.display = 'none';



                if (headerActions) headerActions.style.display = 'none';



                hideResultsNavigation();



                if (galaxyPane) galaxyPane.style.display = 'block';



                if (document.getElementById('cti-pane')) document.getElementById('cti-pane').style.display = 'none';



                hideYaraPanes();



                hideSimilarityPane();



                hideMantisAiPane();



                hideTgPane();



                hidePocIndexPane();



                if (document.getElementById('history-pane')) document.getElementById('history-pane').style.display = 'none';



                const section = item.dataset.galaxySection || (currentTab === 'mwtools' ? 'malware-tools' : 'threat-actor');



                tabTitle.textContent = section === 'malware-tools' ? 'Malware & Tools' : 'Threat Actors';

                currentViewIsAuxiliary = true;

                window.KnowledgeBase.open(section, knowledgeRoute);

                knowledgeRoute = '';



                return;



            } else if (currentTab === 'yara-explorer') {






                if (searchContainer) searchContainer.style.display = 'none';



                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';



                if (resultsContainer) resultsContainer.style.display = 'none';



                if (headerActions) headerActions.style.display = 'none';



                hideResultsNavigation();



                if (galaxyPane) galaxyPane.style.display = 'none';



                if (document.getElementById('cti-pane')) document.getElementById('cti-pane').style.display = 'none';



                hideYaraPanes();



                hideSimilarityPane();



                hideMantisAiPane();



                hideTgPane();



                hidePocIndexPane();



                if (document.getElementById('history-pane')) document.getElementById('history-pane').style.display = 'none';



                tabTitle.textContent = 'YARA';



                currentViewIsAuxiliary = true;



                yaraShowView(yaraPendingView || 'yara-explorer');
                yaraPendingView = '';



                return;



            } else if (currentTab.startsWith('sigma-')) {

                hideAuxiliaryPanes();

                hideYaraPanes();

                hideSimilarityPane();

                hideMantisAiPane();

                hideTgPane();

                hidePocIndexPane();

                const hud = document.getElementById('m-home-hud');

                if (hud) hud.style.display = 'none';

                const homePane = document.getElementById('mantis-home-pane');

                if (homePane) homePane.style.display = 'none';

                const sigmaPane = document.getElementById('sigma-pane');

                if (sigmaPane) sigmaPane.style.display = 'flex';

                if (document.getElementById('history-pane')) document.getElementById('history-pane').style.display = 'none';



                const sigmaTitles = {

                    'sigma-rules': 'SIGMA · Rules Explorer',

                    'sigma-stats': 'SIGMA · Detection Statistics',

                    'sigma-emerging': 'SIGMA · Emerging Threats & CVEs',

                    'sigma-mitre': 'SIGMA · MITRE ATT&CK Matrix',

                    'sigma-convert': 'SIGMA · Query Converter',

                    'sigma-manager': 'SIGMA · Manager'

                };

                tabTitle.textContent = sigmaTitles[currentTab] || 'SIGMA';

                currentViewIsAuxiliary = true;



                if (typeof window.openSigmaTab === 'function') {

                    window.openSigmaTab(currentTab);

                }

                return;



            } else if (isSimilarityTab(currentTab)) {






                if (searchContainer) searchContainer.style.display = 'none';



                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';



                if (resultsContainer) resultsContainer.style.display = 'none';



                if (headerActions) headerActions.style.display = 'none';



                hideResultsNavigation();



                if (galaxyPane) galaxyPane.style.display = 'none';



                if (document.getElementById('cti-pane')) document.getElementById('cti-pane').style.display = 'none';



                hideYaraPanes();



                hideMantisAiPane();



                hideTgPane();



                hidePocIndexPane();



                if (document.getElementById('history-pane')) document.getElementById('history-pane').style.display = 'none';



                if (document.getElementById('similarity-pane')) document.getElementById('similarity-pane').style.display = 'flex';



                const simTitles = {

                    'similarity-dashboard': 'Similarity · Overview',

                    'similarity-entities': 'Similarity · Families',

                    'similarity-compare': 'Similarity · Compare'

                };



                tabTitle.textContent = simTitles[currentTab] || 'Similarity';



                currentViewIsAuxiliary = true;



                if (typeof openSimilarityPane === 'function') openSimilarityPane(currentTab);



                return;



            } else if (currentTab === 'binary-reversing') {
                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();
                document.getElementById('binary-reversing-pane').style.display = 'flex';
                tabTitle.textContent = 'Binary Reversing';
                currentViewIsAuxiliary = true;
                if (typeof openBinaryReversing === 'function') openBinaryReversing();
                return;
            } else if (currentTab === 'binary-lab') {






                if (searchContainer) searchContainer.style.display = 'none';



                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';



                if (resultsContainer) resultsContainer.style.display = 'none';



                if (headerActions) headerActions.style.display = 'none';



                hideResultsNavigation();



                hideAuxiliaryPanes();



                if (document.getElementById('binary-lab-pane')) document.getElementById('binary-lab-pane').style.display = 'block';



                tabTitle.textContent = 'AI Binary Analysis Lab';



                currentViewIsAuxiliary = true;



                if (typeof openBinaryLab === 'function') openBinaryLab();



                return;

            } else if (currentTab === 'malware-db') {

                if (searchContainer) searchContainer.style.display = 'none';
                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';
                if (resultsContainer) resultsContainer.style.display = 'none';
                if (headerActions) headerActions.style.display = 'none';
                hideResultsNavigation();
                hideAuxiliaryPanes();

                if (document.getElementById('malware-db-pane')) document.getElementById('malware-db-pane').style.display = 'block';
                tabTitle.textContent = 'Malware Repository';
                currentViewIsAuxiliary = true;

                if (window.MalwareDB && typeof window.MalwareDB.fetch === 'function') {
                    window.MalwareDB.fetch();
                }

                return;



            } else if (currentTab === 'cti') {






                if (searchContainer) searchContainer.style.display = 'none';



                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';



                if (resultsContainer) resultsContainer.style.display = 'none';



                if (headerActions) headerActions.style.display = 'none';



                hideResultsNavigation();



                if (galaxyPane) galaxyPane.style.display = 'none';



                hidePocIndexPane();



                hideYaraPanes();



                hideSimilarityPane();



                hideMantisAiPane();



                hideTgPane();



                if (document.getElementById('history-pane')) document.getElementById('history-pane').style.display = 'none';



                if (document.getElementById('cti-pane')) document.getElementById('cti-pane').style.display = 'flex';



                tabTitle.textContent = 'CTI Articles';



                currentViewIsAuxiliary = true;



                window.openCtiArticles();



                return;



            } else if (['poc-index', 'aof-intel', 'osv-malicious', 'data-feeds'].includes(currentTab)) {






                if (searchContainer) searchContainer.style.display = 'none';



                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';



                if (resultsContainer) resultsContainer.style.display = 'none';



                if (headerActions) headerActions.style.display = 'none';



                hideResultsNavigation();



                if (galaxyPane) galaxyPane.style.display = 'none';



                if (document.getElementById('cti-pane')) document.getElementById('cti-pane').style.display = 'none';



                hideYaraPanes();



                hideSimilarityPane();



                hideMantisAiPane();



                hideTgPane();



                if (document.getElementById('history-pane')) document.getElementById('history-pane').style.display = 'none';



                hidePocIndexPane();
                if (currentTab === 'data-feeds') {
                    currentViewIsAuxiliary = true;
                    tabTitle.textContent = 'Data Feeds';
                    if (contentHeader) contentHeader.style.display = 'none';
                    feedPane.style.display = 'block';
                    loadFeedCatalog();
                    return;
                }
                tabTitle.textContent = { 'osv-malicious': 'Malicious Packages', 'aof-intel': 'AOF Intelligence' }[currentTab] || 'Vulnerability Intelligence';
                currentViewIsAuxiliary = true;
                if (currentTab === 'osv-malicious') window.openOsvMaliciousPane();

                else if (currentTab === 'aof-intel') window.openAofIntelligence();
                else window.openPocIndexPane();



                return;



            } else if (currentTab === 'tg-channel-mon' || currentTab === 'tg-invest' || currentTab === 'tg-info' || currentTab === 'tg-auth-settings') {






                if (searchContainer) searchContainer.style.display = 'none';



                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';



                if (resultsContainer) resultsContainer.style.display = 'none';



                if (headerActions) headerActions.style.display = 'none';



                hideResultsNavigation();



                if (galaxyPane) galaxyPane.style.display = 'none';



                if (document.getElementById('cti-pane')) document.getElementById('cti-pane').style.display = 'none';



                hideYaraPanes();



                hideSimilarityPane();



                hideMantisAiPane();



                hidePocIndexPane();



                if (document.getElementById('history-pane')) document.getElementById('history-pane').style.display = 'none';



                if (document.getElementById('tg-pane')) document.getElementById('tg-pane').style.display = 'flex';



                const tgTitles = {
                    'tg-channel-mon': 'Telegram Channel Monitor',
                    'tg-auth-settings': 'Telegram Authentication',
                    'tg-invest': 'Telegram Toolkit',
                    'tg-info': 'Telegram Toolkit'
                };
                tabTitle.textContent = tgTitles[currentTab] || 'Telegram Toolkit';
                const tgContentHeader = document.querySelector('.main-content > .content-header');
                if (tgContentHeader) tgContentHeader.style.display = currentTab === 'tg-auth-settings' ? 'none' : '';



                currentViewIsAuxiliary = true;



                if (typeof openTg === 'function') openTg(currentTab);



                return;



            } else if (['history', 'infra-history'].includes(currentTab)) {






                if (searchContainer) searchContainer.style.display = 'none';



                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';



                if (resultsContainer) resultsContainer.style.display = 'none';



                if (headerActions) headerActions.style.display = 'none';



                hideResultsNavigation();



                if (galaxyPane) galaxyPane.style.display = 'none';



                if (document.getElementById('cti-pane')) document.getElementById('cti-pane').style.display = 'none';



                hideYaraPanes();



                hideSimilarityPane();



                hideMantisAiPane();



                hideTgPane();



                hidePocIndexPane();



                if (document.getElementById('history-pane')) document.getElementById('history-pane').style.display = 'flex';



                tabTitle.textContent = {
                    history: 'IOC Lookup History',
                    'infra-history': 'Infra History'
                }[currentTab];



                currentViewIsAuxiliary = true;



                if (typeof openHistoryPane === 'function') openHistoryPane();



                return;



            } else {



                if (galaxyPane) galaxyPane.style.display = 'none';



                if (document.getElementById('cti-pane')) document.getElementById('cti-pane').style.display = 'none';



                hidePocIndexPane();



                hideYaraPanes();



                hideSimilarityPane();



                hideMantisAiPane();



                hideTgPane();



                if (document.getElementById('history-pane')) document.getElementById('history-pane').style.display = 'none';



                if (searchContainer) searchContainer.style.display = 'block';



                if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'block';



                if (resultsContainer) resultsContainer.style.display = 'block';



                if (headerActions) headerActions.style.display = 'flex';



            }







            if (currentTab === 'hash') {



                inputField.removeAttribute('list');



                tabTitle.textContent = 'Hash Lookup';



                inputField.placeholder = 'Enter MD5, SHA-1, SHA-256, SHA-512, or SHA3-384 hash...';



            } else if (currentTab === 'domain') {



                inputField.removeAttribute('list');



                tabTitle.textContent = 'Domain Lookup';



                inputField.placeholder = 'Enter domain or URL (e.g. example.com)...';



            } else if (currentTab === 'ip') {



                inputField.removeAttribute('list');



                tabTitle.textContent = 'IP Lookup';



                inputField.placeholder = 'Enter IPv4 or IPv6 address...';



            } else if (currentTab === 'url') {



                inputField.removeAttribute('list');



                tabTitle.textContent = 'URL Lookup';



                inputField.placeholder = 'Enter full URL (e.g. https://example.com/path?x=1)...';



            } else if (currentTab === 'keyword') {



                inputField.removeAttribute('list');



                tabTitle.textContent = 'Keyword Lookup';



                inputField.placeholder = 'Enter any keyword, tag, or indicator...';



            } else if (currentTab === 'infra') {



                inputField.removeAttribute('list');



                tabTitle.textContent = 'Infra Search';



                inputField.placeholder = 'Enter IP, Domain, or keyword query...';



            }







            // Restore state for new tab



            const cache = tabCaches[currentTab];



            activeKeywordType = currentTab === 'keyword' ? (cache.keywordType || 'all') : 'all';






            inputField.value = cache.input;



            currentResults = cache.currResults;







            renderSourceSelector(); // update source pills for new tab







            if (cache.resultNodes) {



                resultsContainer.replaceChildren(...cache.resultNodes);



                restoreResultsNavigation(false);



                saveBtn.style.display = cache.showSave || 'inline-flex';



            } else {



                resultsContainer.innerHTML = `



                    <div class="empty-state"></div>



                `;



                hideResultsNavigation(true);



                saveBtn.style.display = 'none';



            }



        });



    });







    if (resetBtn) {



        resetBtn.addEventListener('click', () => {



            inputField.value = '';
            handleRealtimeAutoDetect({ fromInput: true });
            updateIocTabUI();



            resultsContainer.innerHTML = `



                <div class="empty-state"></div>



            `;



            cancelIocRun(activeIocRun);
            hideResultsNavigation(true);



            saveBtn.style.display = 'none';



            currentResults = null;



        });



    }







    // Render Helpers



    // Handle interactive pivoting



    document.addEventListener('click', (e) => {



        const netapiCveBtn = e.target.closest('.netapi-nav-cve');
        if (netapiCveBtn) {
            e.preventDefault();
            const cve = netapiCveBtn.dataset.cve || '';
            if (cve) {
                document.querySelector('.nav-item[data-tab="poc-index"]')?.click();
                window.openPocIndexPane(cve);
            }
            return;
        }

        const netapiIpBtn = e.target.closest('.netapi-nav-ip');
        if (netapiIpBtn) {
            e.preventDefault();
            const ipVal = netapiIpBtn.dataset.ip || '';
            if (ipVal) {
                document.querySelector('.nav-item[data-tab="ioc-search"]')?.click();
                setTimeout(() => {
                    const tabBtn = document.querySelector('.tab-btn[data-type="ip"]');
                    if (tabBtn) tabBtn.click();
                    const inp = document.getElementById('search-input');
                    if (inp) {
                        inp.value = ipVal;
                        document.getElementById('btn-search')?.click();
                    }
                }, 150);
            }
            return;
        }

        const netapiMwBtn = e.target.closest('.netapi-nav-malware');
        if (netapiMwBtn) {
            e.preventDefault();
            const mw = netapiMwBtn.dataset.malware || '';
            if (mw) {
                window.KnowledgeBase.pivot('malware-tools', mw);
            }
            return;
        }

        const netapiCveSummary = e.target.closest('.netapi-cve-details > summary');
        if (netapiCveSummary) {
            const det = netapiCveSummary.parentElement;
            if (det && !det.dataset.loaded) {
                det.dataset.loaded = '1';
                const cve = det.dataset.cve || '';
                const body = det.querySelector('.netapi-cve-body');
                fetch(`${API_BASE}/api/netapi/cve/${encodeURIComponent(cve)}`)
                    .then(r => r.json())
                    .then(info => {
                        if (!body) return;
                        if (!info || !info.observed) {
                            body.textContent = info?.context_note || 'No honeypot exploitation attempts observed in cached NetAPI feeds.';
                            return;
                        }
                        const tr = info.window_trends || {};
                        body.innerHTML = `
                            <div style="display:flex;flex-wrap:wrap;gap:10px;margin-bottom:6px;">
                                <span>Status: <strong style="color:var(--accent);">${escapeHtml(info.status === 'active_attempts_observed' ? 'Active Honeypot Attempts (48h)' : 'Historical Attempts (30d)')}</strong></span>
                                <span>Unique IPs: <strong>${Number(info.unique_attacking_ips || 0).toLocaleString()}</strong></span>
                                <span>Sensors (max): <strong>${Number(info.max_reporting_sensors || 0)}</strong></span>
                                <span>Observed: <strong>${escapeHtml(info.first_seen || '—')} – ${escapeHtml(info.last_seen || '—')}</strong></span>
                            </div>
                            <div style="margin-bottom:6px;color:var(--text-muted);">
                                Window trends: 24h: <strong>${Number(tr['24h'] || 0).toLocaleString()}</strong> · 48h: <strong>${Number(tr['48h'] || 0).toLocaleString()}</strong> · 7d: <strong>${Number(tr['7d'] || 0).toLocaleString()}</strong> · 30d: <strong>${Number(tr['30d'] || 0).toLocaleString()}</strong>
                            </div>
                            ${(info.attack_classifications || []).length ? `<div class="netapi-chip-row"><strong>Attacks:</strong> ${(info.attack_classifications || []).map(a => `<span class="netapi-pill">${escapeHtml(a.name)} (${Number(a.unique_ips || 0).toLocaleString()})</span>`).join('')}</div>` : ''}
                            ${(info.mitre || []).length ? `<div class="netapi-chip-row"><strong>MITRE:</strong> ${(info.mitre || []).map(m => `<a class="netapi-link-chip" href="https://attack.mitre.org/techniques/${encodeURIComponent(m.replace('.', '/'))}/" target="_blank" rel="noopener noreferrer">${escapeHtml(m)}</a>`).join('')}</div>` : ''}
                            ${(info.top_countries || []).length ? `<div class="netapi-chip-row"><strong>Top Countries:</strong> ${(info.top_countries || []).slice(0, 6).map(c => `<span class="netapi-pill">${escapeHtml(c.country)}: ${Number(c.unique_ips || 0).toLocaleString()}</span>`).join('')}</div>` : ''}
                            ${(info.top_asns || []).length ? `<div class="netapi-chip-row"><strong>Top ASNs:</strong> ${(info.top_asns || []).slice(0, 4).map(a => `<span class="netapi-pill">AS${escapeHtml(String(a.asn))} ${escapeHtml(a.as_name)} (${Number(a.unique_ips || 0).toLocaleString()})</span>`).join('')}</div>` : ''}
                            ${(info.sample_ips || []).length ? `<div class="netapi-chip-row"><strong>Pivot Sample IPs:</strong> ${(info.sample_ips || []).slice(0, 6).map(ip => `<button type="button" class="netapi-link-chip netapi-nav-ip" data-ip="${escapeHtml(ip)}">${escapeHtml(ip)}</button>`).join('')}</div>` : ''}
                            <div style="font-size:0.71rem;color:var(--text-muted);margin-top:6px;">${escapeHtml(info.context_note || '')} · ${escapeHtml(info.attribution || '')}</div>
                        `;
                    })
                    .catch(err => {
                        if (body) body.textContent = `Failed to load NetAPI CVE details: ${err.message || err}`;
                    });
            }
        }







        const link = e.target.closest('.pivot-link');



        if (link) {



            e.preventDefault();



            return;



        }







        // Article details modal: bound globally so CTI article buttons work



        // from any view (stream, keyword results) without opening CTI first.



        const opener = e.target.closest('.cti-open-article');



        if (opener) {



            e.preventDefault();



            const id = opener.dataset.articleId;



            window.ctiOpenArticle(id);
        }



































        const githubLoad = e.target.closest('.github-load');



        if (githubLoad) {



            e.preventDefault();



            const targetId = githubLoad.dataset.target || '', nearby = githubLoad.closest('.ghx-row, .intel-card');
            // The same owner can be listed in several rows, so the closest target wins.
            const targetDiv = targetId && (nearby?.querySelector(`#${CSS.escape(targetId)}`) || document.getElementById(targetId));



            if (!targetDiv) return;



            if (githubLoad.dataset.loaded === '1') {



                targetDiv.style.display = targetDiv.style.display === 'none' ? 'block' : 'none';



                return;



            }



            const kind = githubLoad.dataset.kind || '';



            const payload = {



                kind,



                repo: githubLoad.dataset.repo || '',



                username: githubLoad.dataset.username || '',



                org: githubLoad.dataset.org || '',



                sha: githubLoad.dataset.sha || '',



                path: githubLoad.dataset.path || '',



                issue_number: Number(githubLoad.dataset.issueNumber || '0'),



                page: Number(githubLoad.dataset.page || '1'),



                github_key: localStorage.getItem('ioc_github_key') || ''



            };



            githubLoad.disabled = true;



            const origLabel = githubLoad.innerHTML;



            githubLoad.textContent = 'Loading...';



            targetDiv.innerHTML = `<div style="color:var(--text-muted); font-size:0.8rem; margin-top:8px;"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Loading GitHub data...</div>`;



            fetch(`${API_BASE}/api/github-lazy`, {



                method: 'POST',



                headers: { 'Content-Type': 'application/json' },



                body: JSON.stringify(payload)



            })



                .then(async resp => { const body = await resp.json(); return resp.ok ? body : { error: body.detail || `HTTP ${resp.status}` }; })



                .then(resData => {



                    targetDiv.innerHTML = renderGithubLazy(kind, resData) + (resData.error ? window.IocGithub.rateHtml(resData.rate_limit) : '');



                    if (!resData.error) githubLoad.dataset.loaded = '1';



                    githubLoad.disabled = false;



                    githubLoad.innerHTML = origLabel;



                    const wrapper = targetDiv.closest('.result-block');



                    if (wrapper) {



                        sortResultCards(wrapper);



                        const idx = Number((wrapper.id || '').replace('result-item-', '') || '0');



                        if (typeof rebuildResultSubNav === 'function') rebuildResultSubNav(idx, wrapper);



                    }



                })



                .catch(err => {



                    targetDiv.innerHTML = `<div style="color:var(--danger); font-size:0.8rem; margin-top:8px;">Failed to fetch: ${esc(err.message)}</div>`;



                    githubLoad.disabled = false;



                    githubLoad.innerHTML = origLabel;



                });



        }





















        const kwLink = e.target.closest('.pivot-keyword-link');



        if (kwLink) {



            e.preventDefault();



            return;



        }







        const rlCopy = e.target.closest('.rl-copy');



        if (rlCopy) {



            e.preventDefault();



            const text = rlCopy.dataset.copy || '';



            const done = () => {



                const orig = rlCopy.textContent;



                rlCopy.textContent = 'Copied';



                setTimeout(() => { rlCopy.textContent = orig; }, 1200);



            };



            if (navigator.clipboard && navigator.clipboard.writeText) {



                navigator.clipboard.writeText(text).then(done).catch(() => { });



            } else {



                const ta = document.createElement('textarea');



                ta.value = text;



                document.body.appendChild(ta);



                ta.select();



                try { document.execCommand('copy'); done(); } catch (_) { }



                ta.remove();



            }



        }











































        const triageDl = e.target.closest('.triage-download');



        if (triageDl) {



            e.preventDefault();



            if (!confirm('This will download a potentially malicious artifact from Hatching Triage. Continue?')) return;



            let taskId = triageDl.dataset.task || '';



            const card = triageDl.closest('.triage-run, .mb-card');



            const taskSelect = card ? card.querySelector('.triage-task-select') : null;



            if (taskSelect && taskSelect.value) taskId = taskSelect.value;



            const triageKey = document.getElementById('triage-key')?.value.trim() || localStorage.getItem('ioc_triage_key') || '';



            fetch(`${API_BASE}/api/triage-download`, {



                method: 'POST',



                headers: { 'Content-Type': 'application/json' },



                body: JSON.stringify({ sample_id: triageDl.dataset.sampleId, task_id: taskId, kind: triageDl.dataset.kind, triage_key: triageKey })



            })



                .then(resp => {



                    if (!resp.ok) return resp.json().then(j => { throw new Error(j.detail || `Server returned ${resp.status}`); });



                    return resp.blob().then(blob => ({ blob }));



                })



                .then(({ blob }) => {



                    const a = document.createElement('a');



                    a.href = URL.createObjectURL(blob);



                    a.download = `triage_${triageDl.dataset.sampleId}_${triageDl.dataset.kind}`;



                    document.body.appendChild(a);



                    a.click();



                    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);



                })



                .catch(err => showNotification('Triage download failed: ' + err.message));



        }







        const sourceTab = e.target.closest('.result-source-tab');



        if (sourceTab) {



            e.preventDefault();



            const resultIndex = Number(sourceTab.dataset.resultIndex || '0');



            if (sourceTab.dataset.source) {



                activateResultSourceTab(resultIndex, sourceTab.dataset.source, sourceTab.dataset.scope === 'dock');



            }



        }



    });







    // Check URL parameters for initial load



    window.addEventListener('DOMContentLoaded', async () => {



        // Fetch metadata for autocomplete



        try {



            const abusechMetaKey = document.getElementById('abusech-key')?.value?.trim() || localStorage.getItem('ioc_abusech_key') || '';



            const abusechMetaHeaders = { headers: abusechMetaKey ? { 'X-Provider-Key': abusechMetaKey } : {} };



            const tagsRes = await fetch('/api/meta/tags', abusechMetaHeaders);



            if (tagsRes.ok) {



                const tags = await tagsRes.json();



                const tagList = document.getElementById('tag-list');



                tags.forEach(t => {



                    const opt = document.createElement('option');



                    opt.value = t;



                    tagList.appendChild(opt);



                });



            }



            const mwRes = await fetch('/api/meta/malware', abusechMetaHeaders);



            if (mwRes.ok) {



                const mw = await mwRes.json();



                const mwList = document.getElementById('malware-list');



                for (const key in mw) {



                    const opt = document.createElement('option');



                    opt.value = mw[key]; // The printable name



                    mwList.appendChild(opt);



                }



            }



        } catch (e) {



            console.error("Failed to load metadata:", e);



        }







        // Keyword select removed







        const urlParams = new URLSearchParams(window.location.search);



        const lookupVal = urlParams.get('lookup') || urlParams.get('q');



        const lookupType = urlParams.get('type') || urlParams.get('tab');



        const kwType = urlParams.get('kwtype');







        if (lookupVal && lookupType) {



            const deepLinkTab = lookupType === 'ktip-ta' ? 'ta' : lookupType;
            if (lookupType === 'ktip-ta') knowledgeRoute = 'kaspersky';



            const nav = Array.from(navItems).find(item => item.dataset.tab === deepLinkTab);







            if (deepLinkTab === 'poc-index') {



                setTimeout(() => {



                    nav?.click();
                    window.openPocIndexPane(lookupVal);
                }, 0);



            } else if (isRansomwareTab(deepLinkTab)) {

                window.openRansomware?.(lookupVal, deepLinkTab);

            } else {



                const _IOC_DL_TYPES = ['hash', 'domain', 'ip', 'url', 'keyword'];



                if (_IOC_DL_TYPES.includes(deepLinkTab)) {



                    switchToIocSearch(deepLinkTab);



                    setTimeout(() => {



                        inputField.value = lookupVal;



                        updateIocTabUI();



                        performSearch(deepLinkTab === 'keyword' ? kwType || 'all' : 'all');



                    }, 100);



                } else {



                    currentTab = deepLinkTab;



                    nav?.click();



                    setTimeout(() => {



                        inputField.value = lookupVal;



                        if (!isThreatActorTab(currentTab)) performSearch(lookupType === 'keyword' ? kwType || 'all' : 'all');



                    }, 100);



                }



            }



        }



    });







    const esc = (str) => {



        if (str === undefined || str === null) return '';



        const d = document.createElement('div');



        d.textContent = String(str);



        return d.innerHTML;



    };



    window.esc = esc;







    const renderError = (error) => {



        let message = 'Unknown error';



        if (typeof error === 'string') {



            message = error;



        } else if (error === true) {



            message = 'Provider returned an API error without details';



        } else if (error) {



            message = error.message || error.detail || JSON.stringify(error);



        }



        return `<div class="hash-intel-empty" style="color:var(--danger);">Lookup error: ${esc(message || 'Unknown error')}</div>`;



    };







    const renderNoData = (message = 'No data found') => {



        return `<div class="hash-intel-empty">${esc(message)}</div>`;



    };







    const isEmptyProviderResponse = (data) => {



        if (!data) return true;



        if (Array.isArray(data)) return !data.some(item => hasProviderFindings(item));



        if (Array.isArray(data.data)) return data.data.length === 0;



        if (Array.isArray(data.results)) return data.results.length === 0;



        if (typeof data === 'object') {



            const keys = Object.keys(data).filter(key => !['query', 'term', 'total'].includes(key));



            return keys.length === 0;



        }



        return false;



    };







    const parseJsonMaybe = (value) => {



        if (typeof value !== 'string') return null;



        try {



            return JSON.parse(value);



        } catch (_) {



            const jsonStart = value.indexOf('{');



            if (jsonStart !== -1) {



                try {



                    return JSON.parse(value.slice(jsonStart));



                } catch (_) {



                    return null;



                }



            }



        }



        return null;



    };







    const readableProviderError = (errorData, depth = 0) => {



        if (depth > 8) return 'Provider returned a deeply nested error response';



        if (!errorData) return 'Unknown provider error';



        if (typeof errorData === 'string') {



            if (/<!doctype html|<html|challenges\.cloudflare\.com|just a moment/i.test(errorData)) {



                if (/status\s*403|http\s*403|forbidden/i.test(errorData)) return 'Access denied (HTTP 403); provider returned an HTML challenge page.';



                return 'Provider returned an HTML challenge page instead of JSON.';



            }



            if (/token_not_valid|token is invalid|invalid or expired|given token not valid/i.test(errorData)) {



                return 'API token is invalid or expired.';



            }



            if (/daily quota exceeded/i.test(errorData)) {



                const parsed = parseJsonMaybe(errorData);



                return parsed?.error || errorData;



            }



            if (/http 403|status 403|forbidden/i.test(errorData)) return 'Access denied (HTTP 403).';



            if (isNotFoundMessage(errorData)) return 'Not Found';



            const parsed = parseJsonMaybe(errorData);



            if (parsed) return readableProviderError(parsed, depth + 1);



            return errorData;



        }







        if (Array.isArray(errorData.errors)) {



            const messages = errorData.errors



                .map(err => {



                    if (typeof err === 'string') return err;



                    if (err?.message && typeof err.message === 'object') return err.message.message || err.message.code;



                    return err?.message || err?.detail || err?.code || '';



                })



                .filter(Boolean);



            const invalidToken = messages.find(msg => /invalid|expired|token/i.test(msg));



            return invalidToken || messages[0] || 'Provider returned an API error';



        }







        const rawMessage = errorData.message || errorData.detail || errorData.error;



        if (rawMessage) {



            const parsedMessage = parseJsonMaybe(rawMessage);



            if (parsedMessage) return readableProviderError(parsedMessage, depth + 1);



            return readableProviderError(rawMessage, depth + 1);



        }







        const stringified = JSON.stringify(errorData);



        if (/token_not_valid|token is invalid|invalid or expired|given token not valid/i.test(stringified)) {



            return 'API token is invalid or expired.';



        }



        if (/daily quota exceeded/i.test(stringified)) {



            return errorData.error || 'Daily quota exceeded.';



        }



        return stringified || 'Provider returned an empty error response';



    };







    const isNotFoundMessage = (message) => /^(not found|no data|no results|no results found|404|http 404)$/i.test(String(message || '').trim());







    const isQuotaMessage = (message) => /quota|rate limit|daily limit|monthly limit|too many requests|http 429/i.test(String(message || ''));







    const extractProviderIssues = (data, path = '', seen = new WeakSet(), depth = 0) => {



        if (!data || typeof data !== 'object') return [];



        if (seen.has(data) || depth > 6) return [];



        seen.add(data);



        if (data.error) {



            return [{



                path,



                status: typeof data.error === 'string' ? data.error : 'Provider error',



                message: readableProviderError(data)



            }];



        }



        return Object.entries(data).flatMap(([key, value]) => {



            const childPath = path ? `${path}.${key}` : key;



            return extractProviderIssues(value, childPath, seen, depth + 1);



        });



    };







    const hasProviderFindings = (value, seen = new WeakSet(), depth = 0) => {



        if (!value) return false;



        if (Array.isArray(value)) return value.some(item => {



            if (item === undefined || item === null || item === '') return false;



            if (typeof item !== 'object') return true;



            return hasProviderFindings(item, seen, depth + 1);



        });



        if (typeof value !== 'object') return Boolean(value);



        if (seen.has(value) || depth > 6) return false;



        seen.add(value);



        if (value.error) return false;



        if (Array.isArray(value.results)) return value.results.length > 0;



        if (Array.isArray(value.data)) return value.data.length > 0;



        const keys = Object.keys(value).filter(key => !['query', 'term', 'total', 'size', 'page', 'mode', 'error'].includes(key));



        return keys.some(key => {



            const child = value[key];



            if (typeof child !== 'object') return child !== null && child !== '';



            return hasProviderFindings(child, seen, depth + 1);



        });



    };







    const formatProviderValue = (value) => {



        if (value === undefined || value === null || value === '') return '';



        if (Array.isArray(value)) {



            return value.map(formatProviderValue).filter(Boolean).join(', ');



        }



        if (typeof value === 'object') {



            const preferred = ['value', 'name', 'host', 'hostname', 'domain', 'ip', 'address', 'email', 'asn', 'as_number', 'cidr', 'port', 'service', 'service_name', 'protocol', 'title', 'url'];



            const values = preferred



                .filter(key => value[key] !== undefined && value[key] !== null && value[key] !== '')



                .map(key => `${key.replace(/_/g, ' ')}: ${formatProviderValue(value[key])}`)



                .filter(Boolean);



            if (values.length) return values.join('; ');



            try {



                return JSON.stringify(value);



            } catch (_) {



                return String(value);



            }



        }



        return String(value);



    };







    const renderKeyValueRows = (obj, keys = []) => {



        const rows = keys



            .map(([label, key]) => {



                const value = typeof key === 'function' ? key(obj) : obj?.[key];



                if (value === undefined || value === null || value === '') return '';



                const displayValue = formatProviderValue(value);



                if (!displayValue) return '';



                return `<tr><td style="width:145px; color:var(--text-muted);">${esc(label)}</td><td style="word-break:break-word;">${esc(displayValue)}</td></tr>`;



            })



            .filter(Boolean)



            .join('');



        return rows ? `<table class="vt-table"><tbody>${rows}</tbody></table>` : '';



    };







    const renderObjectSummary = (obj) => {



        if (!obj || typeof obj !== 'object') return esc(String(obj || ''));



        const rows = Object.entries(obj)



            .filter(([key, value]) => !['raw', 'html', 'body', 'content'].includes(String(key).toLowerCase()) && value !== undefined && value !== null && value !== '' && !(Array.isArray(value) && value.length === 0))



            .slice(0, 16)



            .map(([key, value]) => {



                const text = formatProviderValue(value);



                if (!text) return '';



                const label = String(key).replace(/_/g, ' ').replace(/\b\w/g, ch => ch.toUpperCase());



                return `<tr><td style="width:145px; color:var(--text-muted);">${esc(label)}</td><td style="word-break:break-word;">${esc(text)}</td></tr>`;



            })



            .filter(Boolean)



            .join('');



        if (rows) return `<table class="vt-table"><tbody>${rows}</tbody></table>`;



        return renderRawJson(obj);



    };


    const renderGenericRecordCards = (items, fields = []) => {



        if (!Array.isArray(items) || items.length === 0) return '';



        return `<div style="display:flex; flex-direction:column; gap:8px;">${items.slice(0, 50).map(item => {



            if (!item || typeof item !== 'object') {



                return `<div style="background:rgba(255,255,255,0.03); border:1px solid var(--border); border-radius:6px; padding:10px; word-break:break-word;">${esc(String(item))}</div>`;



            }



            const rows = fields.length ? (renderKeyValueRows(item, fields) || renderObjectSummary(item)) : renderObjectSummary(item);



            return `<div style="background:rgba(255,255,255,0.03); border:1px solid var(--border); border-radius:6px; padding:10px;">${rows}</div>`;



        }).join('')}</div>`;



    };














    const vtStatsPill = (label, value, cls = '') => (value !== undefined && value !== null && value !== '')



        ? `<span class="vt-stat-pill ${cls}"><b>${esc(value)}</b>${esc(label)}</span>`



        : '';







    const vtFirst = (...values) => values.find(v => v !== undefined && v !== null && String(v).trim() !== '');







    const renderVtCompressedParents = (items = []) => {



        if (!Array.isArray(items) || items.length === 0) return '';



        return `<div class="vt-parent-list">${items.slice(0, 30).map(item => {



            const attr = item?.attributes || {};



            const links = item?.links || {};



            const hash = vtFirst(attr.sha256, item.id, attr.md5, attr.sha1, '');



            const names = Array.isArray(attr.names) ? attr.names.filter(Boolean) : [];



            const name = vtFirst(attr.meaningful_name, attr.name, attr.filename, names[0], hash, 'Unknown parent');



            const type = vtFirst(attr.type_description, attr.type_tag, attr.type_extension, item.type, 'file');



            const ext = vtFirst(attr.type_extension, '');



            const size = attr.size ? `${Math.round(Number(attr.size) / 1024).toLocaleString()} KB` : '';



            const stats = attr.last_analysis_stats || {};



            const bundle = attr.bundle_info || {};



            const archiveMeta = attr.exiftool || {};



            const compressedSize = vtFirst(archiveMeta.ZipCompressedSize, archiveMeta.zip_compressed_size, bundle.compressed_size, '');



            const uncompressedSize = vtFirst(archiveMeta.ZipUncompressedSize, archiveMeta.zip_uncompressed_size, bundle.uncompressed_size, attr.uncompressed_size, '');



            const fileCount = vtFirst(bundle.num_children, bundle.file_count, attr.contained_files, archiveMeta.FileCount, '');



            const modified = vtFirst(attr.last_modification_date, attr.last_analysis_date, attr.first_submission_date, '');



            const modifiedText = Number(modified) ? new Date(Number(modified) * 1000).toLocaleString() : String(modified || '');



            const typeTags = Array.isArray(attr.type_tags) ? attr.type_tags.slice(0, 6) : [];



            const results = attr.last_analysis_results || {};



            const detectionRows = Object.values(results)



                .filter(r => r && ['malicious', 'suspicious'].includes(String(r.category || '').toLowerCase()))



                .slice(0, 5)



                .map(r => `<span>${esc(r.engine_name || 'Engine')}: <b>${esc(r.result || r.category || '')}</b></span>`)



                .join('');



            const vtUrl = links.self || (hash ? `https://www.virustotal.com/gui/file/${encodeURIComponent(hash)}` : '');



            return `



                <article class="vt-parent-card">



                    <div class="vt-parent-head">



                        <div>



                            <div class="vt-parent-title">${esc(name)}</div>



                            <div class="vt-parent-hash">${hash ? `<a href="#" class="pivot-link" data-type="hash" data-indicator="${esc(hash)}">${esc(hash)}</a>` : esc('Unknown hash')}</div>



                        </div>



                        ${vtUrl ? `<a class="vt-parent-open" href="${esc(vtUrl.replace('/api/v3/files/', '/gui/file/'))}" target="_blank" rel="noopener"><span class="material-symbols-outlined" aria-hidden="true">open_in_new</span> VT</a>` : ''}



                    </div>



                    <div class="vt-parent-meta">



                        ${type ? `<span><span class="material-symbols-outlined" aria-hidden="true">folder_zip</span>${esc(type)}</span>` : ''}



                        ${ext ? `<span>${esc(String(ext).toUpperCase())}</span>` : ''}



                        ${size ? `<span>${esc(size)}</span>` : ''}



                        ${modifiedText ? `<span>Observed ${esc(modifiedText)}</span>` : ''}



                    </div>



                    <div class="vt-stat-row">



                        ${vtStatsPill('Malicious', stats.malicious, 'danger')}



                        ${vtStatsPill('Suspicious', stats.suspicious, 'warning')}



                        ${vtStatsPill('Harmless', stats.harmless, 'good')}



                        ${vtStatsPill('Undetected', stats.undetected, 'muted')}



                    </div>



                    ${(fileCount || compressedSize || uncompressedSize) ? `



                        <div class="vt-parent-archive">



                            ${fileCount ? `<span><b>${esc(fileCount)}</b> files</span>` : ''}



                            ${compressedSize ? `<span><b>${esc(compressedSize)}</b> compressed</span>` : ''}



                            ${uncompressedSize ? `<span><b>${esc(uncompressedSize)}</b> uncompressed</span>` : ''}



                        </div>



                    ` : ''}



                    ${typeTags.length ? `<div class="vt-parent-tags">${typeTags.map(tag => `<span>${esc(tag)}</span>`).join('')}</div>` : ''}



                    ${detectionRows ? `<details class="vt-parent-detections"><summary>Detection names</summary><div>${detectionRows}</div></details>` : ''}



                </article>



            `;



        }).join('')}</div>`;



    };







    const compactJsonForDisplay = (value, maxDepth = 5, seen = new WeakSet()) => {



        if (!value || typeof value !== 'object') return value;



        if (seen.has(value)) return '[Circular]';



        if (maxDepth <= 0) {



            if (Array.isArray(value)) return `[Array(${value.length})]`;



            return `[Object(${Object.keys(value).length})]`;



        }







        seen.add(value);



        if (Array.isArray(value)) {



            return value.slice(0, 50).map(item => compactJsonForDisplay(item, maxDepth - 1, seen));



        }







        const output = {};



        Object.entries(value).slice(0, 120).forEach(([key, child]) => {



            output[key] = compactJsonForDisplay(child, maxDepth - 1, seen);



        });



        const omitted = Object.keys(value).length - Object.keys(output).length;



        if (omitted > 0) output._omitted_keys = omitted;



        return output;



    };







    const renderRawJson = (json) => {



        if (typeof json !== 'string') {



            json = JSON.stringify(compactJsonForDisplay(json), undefined, 2);



        }



        json = json.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');



        const highlighted = json.replace(/("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g, function (match) {



            let cls = 'json-number';



            if (/^"/.test(match)) {



                if (/:$/.test(match)) cls = 'json-key';



                else cls = 'json-string';



            } else if (/true|false/.test(match)) {



                cls = 'json-boolean';



            } else if (/null/.test(match)) {



                cls = 'json-null';



            }



            return '<span class="' + cls + '">' + match + '</span>';



        });



        return `<pre class="json-view">${highlighted}</pre>`;



    };






























































    const tipFeatureToken = () => (localStorage.getItem('ioc_tip_key') || '').trim();
    const tipReportSearch = document.getElementById('ktip-report-search');
    const tipReportTab = document.getElementById('cti-ktip-tab');
    let tipCtiReportRequest;

    function updateTipFeatureControls() {
        const available = !!tipFeatureToken();
        tipReportTab.hidden = !available;
        document.querySelector('#ktip-report-form button').disabled = !available || !!tipCtiReportRequest;
        if (!available) {
            tipCtiReportRequest?.abort();
            tipCtiReportRequest = undefined;
            document.getElementById('ktip-report-results').replaceChildren();
            if (!tipReportSearch.hidden) window.ctiSetView?.('recent');
        }
    }

    async function fetchTipFeature(path, options = {}) {
        const token = tipFeatureToken();
        if (!token) throw new Error(window.MantisApiKeysUI.keyState('tip', { browserOnly: true }).text);
        const response = await fetch(API_BASE + path, {
            ...options, headers: { ...options.headers, 'x-tip-key': token }
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || 'Kaspersky TIP request failed.');
        if (tipFeatureToken() !== token) throw new Error('The Kaspersky TIP token changed. Retry the request.');
        return data;
    }

    window.ktipFetch = fetchTipFeature;

    updateTipFeatureControls();

    const tipReportDate = new Intl.DateTimeFormat(undefined, {
        day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC'
    });

    function renderTipReports(rows, query) {
        const count = rows.length;
        const status = count
            ? `Showing ${count} ${count === 1 ? 'report' : 'reports'} for “${query}”`
            : `No Kaspersky reports matched “${query}”.`;
        const groups = { apt: 'APT', fin: 'Crimeware', ics: 'Industrial' };
        return `<p class="ktip-report-status" role="status">${esc(status)}</p>`
            + (count ? `<div class="ktip-report-list dark-scroll">${rows.map(row => {
                const code = String(row.report_group || '');
                const group = Object.hasOwn(groups, code.toLowerCase()) ? groups[code.toLowerCase()] : code;
                const date = new Date(row.published || '');
                const published = Number.isNaN(date.valueOf()) ? '' : tipReportDate.format(date);
                const title = esc(row.title || row.id || 'Untitled report');
                const meta = `<span class="ktip-report-meta">
                    ${group ? `<span class="ktip-report-type">${esc(group)}</span>` : ''}
                    ${published ? `<time datetime="${date.toISOString()}">${esc(published)}</time>` : ''}
                </span>`;
                const description = esc(row.description);
                return description
                    ? `<details class="ktip-report-row">
                        <summary>${meta}<strong>${title}</strong><span class="ktip-report-preview">${description}</span></summary>
                        <p class="ktip-report-description">${description}</p>
                    </details>`
                    : `<article class="ktip-report-row"><div class="ktip-report-row-static">${meta}<strong>${title}</strong></div></article>`;
            }).join('')}</div>` : '');
    }

    async function searchTipReports(query, output, signal) {
        output.innerHTML = '<p class="ktip-report-status" role="status">Searching Kaspersky reports…</p>';
        try {
            const result = await fetchTipFeature('/api/ktip/reports/search?q=' + encodeURIComponent(query), { signal });
            const rows = Array.isArray(result.items) ? result.items.filter(row => row && typeof row === 'object') : [];
            if (!signal?.aborted) output.innerHTML = renderTipReports(rows, query);
        } catch (error) {
            if (!signal?.aborted) {
                output.innerHTML = `<p class="ktip-report-status" role="status">${esc(error.message)}</p>`;
            }
        }
    }

    document.getElementById('ktip-report-form').addEventListener('submit', async event => {
        event.preventDefault();
        const form = event.currentTarget;
        const query = String(new FormData(form).get('query') || '').trim();
        const button = form.querySelector('button');
        if (!query || button.disabled) return;
        const request = new AbortController();
        tipCtiReportRequest = request;
        button.disabled = true;
        await searchTipReports(query, document.getElementById('ktip-report-results'), request.signal);
        if (tipCtiReportRequest === request) {
            tipCtiReportRequest = undefined;
            button.disabled = !tipFeatureToken();
        }
    });


    const renderThreatFoxKeywordInfo = (info) => {



        // taginfo / malwareinfo keyword responses carry a single object



        // (not the IOC array of search_ioc). Render it instead of "No data".



        if (!info || typeof info !== 'object') return `<div class="hash-intel-empty">No ThreatFox data</div>`;



        const iocLink = (value, iocType = '') => {



            if (!value) return '';



            const raw = String(value);



            let type = 'keyword';



            let indicator = raw;



            if (/^https?:\/\//i.test(raw)) type = 'url';



            else if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$|^[a-f0-9]{96}$/i.test(raw)) type = 'hash';



            else if (String(iocType).toLowerCase().includes('ip') || /^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$/.test(raw)) { type = 'ip'; indicator = raw.replace(/:\d+$/, ''); }



            else if (String(iocType).toLowerCase().includes('domain') || /^[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?$/i.test(raw)) { type = 'domain'; indicator = raw.replace(/:\d+$/, ''); }



            return `<a href="#" class="pivot-link" data-type="${type}" data-indicator="${esc(indicator)}" style="color:var(--accent); text-decoration:none; border-bottom:1px dashed var(--accent); font-family:var(--font-mono); word-break:break-all;">${esc(raw)}</a>`;



        };



        const famLink = (value) => value



            ? `<a href="#" class="pivot-keyword-link" data-kw="${esc(value)}" data-kwtype="malware_family" style="color:var(--accent); text-decoration:none; border-bottom:1px dashed var(--accent);">${esc(value)}</a>`



            : '';



        const tagLink = (value) => value



            ? `<a href="#" class="pivot-keyword-link" data-kw="${esc(value)}" data-kwtype="tag" style="display:inline-block; padding:5px 8px; border:1px solid var(--border); border-radius:5px; background:rgba(255,255,255,0.06); font-size:0.78rem; text-decoration:none; color:var(--text-main);">${esc(value)}</a>`



            : '';



        const name = info.malware_printable || info.malware || info.tag || '';



        const aliases = info.malware_alias ? String(info.malware_alias).split(',').map(a => a.trim()).filter(Boolean) : [];



        const iocs = Array.isArray(info.iocs) ? info.iocs : [];



        const tags = Array.isArray(info.tags) ? info.tags : (info.tag ? [info.tag] : []);



        const count = info.ioc_count ?? info.count ?? iocs.length;



        let html = `<div style="display:flex; flex-direction:column; gap:12px;">`;



        html += `<div style="background:rgba(255,255,255,0.03); border:1px solid var(--border); border-radius:6px; padding:12px;">



            <h4 style="margin:0 0 10px 0; color:var(--accent); font-size:0.9rem;">Keyword Match</h4>



            <table class="vt-table"><tbody>`



            + (name ? `<tr><td style="width:145px; color:var(--text-muted);">Name</td><td style="word-break:break-word; font-weight:700;">${famLink(name)}</td></tr>` : '')



            + (aliases.length ? `<tr><td style="width:145px; color:var(--text-muted);">Aliases</td><td style="word-break:break-word;">${esc(aliases.join(', '))}</td></tr>` : '')



            + (info.malware_malpedia ? `<tr><td style="width:145px; color:var(--text-muted);">Malpedia</td><td><a href="${esc(info.malware_malpedia)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); text-decoration:none; border-bottom:1px dashed var(--accent);">Open Malpedia</a></td></tr>` : '')



            + `<tr><td style="width:145px; color:var(--text-muted);">Associated IOCs</td><td>${esc(String(count))}</td></tr>`



            + `</tbody></table></div>`;



        if (tags.length) html += `<div style="background:rgba(255,255,255,0.03); border:1px solid var(--border); border-radius:6px; padding:12px;"><h4 style="margin:0 0 10px 0; color:var(--accent); font-size:0.9rem;">Tags</h4><div style="display:flex; flex-wrap:wrap; gap:6px;">${tags.map(tagLink).join('')}</div></div>`;



        if (iocs.length) html += `<div style="background:rgba(255,255,255,0.03); border:1px solid var(--border); border-radius:6px; padding:12px;"><h4 style="margin:0 0 10px 0; color:var(--accent); font-size:0.9rem;">Associated IOCs (${iocs.length})</h4><div style="display:flex; flex-direction:column; gap:4px;">${iocs.slice(0, 50).map(i => {



            const val = typeof i === 'string' ? i : (i.ioc || i.value || '');



            const type = typeof i === 'object' ? (i.ioc_type || '') : '';



            return `<div style="padding:5px 10px; background:rgba(255,255,255,0.02); border-radius:5px; border:1px solid rgba(255,255,255,0.05); font-size:0.78rem;">${iocLink(val, type)}</div>`;



        }).join('')}</div></div>`;



        html += `</div>`;



        return html;



    };














    /** Detections of an IP address, domain or URL. File hashes use IocVirusTotal.fileSections. */
    const renderVtDetections = (data, resultType) => {
        if (data && data.error) return renderError(data.error);
        if (!data || !data.data || !data.data.attributes) return `<div class="hash-intel-empty">No VirusTotal detections available</div>`;
        const VT = window.IocVirusTotal, attr = data.data.attributes, t = VT.tally(attr);
        const indicator = String(data.indicator || data.data.id || '').trim();
        const date = attr.date || attr.last_analysis_date;
        const [tone, icon] = t.malicious >= 5 ? ['critical', 'dangerous'] : t.malicious || t.suspicious ? ['warning', 'warning'] : t.clear ? ['clean', 'security'] : ['neutral', 'shield'];
        const verdict = !t.completed ? 'No completed engine verdict' : `${t.malicious} / ${t.completed} engines flagged malicious${t.suspicious ? `, ${t.suspicious} suspicious` : ''}`;
        const path = { ip: 'ip-address', domain: 'domain', url: 'url' }[resultType];
        const label = attr.popular_threat_classification?.suggested_threat_label || '', tags = Array.isArray(attr.tags) ? attr.tags : [];
        const reputation = attr.reputation;
        return `
            <div class="vt-ui-container"><div class="vt-hero-card">
                <div class="vt-hero-top">
                    <div class="vt-hero-verdict">
                        <span class="vt-score-badge ${tone}" title="${esc(VT.ratioTip(t))}"><span class="material-symbols-outlined" aria-hidden="true">${icon}</span> ${esc(verdict)}</span>
                        ${reputation !== undefined && reputation !== null ? `<span class="vt-meta-pill" title="Community reputation"><span class="material-symbols-outlined" aria-hidden="true">star</span> Reputation: <b>${esc(reputation)}</b></span>` : ''}
                    </div>
                    <div class="vt-hero-meta">
                        <span class="vt-meta-pill"><span class="material-symbols-outlined" aria-hidden="true">history</span> Last analysis: <b>${date ? esc(IocSearch.dateTime(Number(date) * 1000)) : 'Unknown'}</b></span>
                        ${path && indicator ? `<a href="https://www.virustotal.com/gui/${path === 'url' ? 'search' : path}/${encodeURIComponent(indicator)}" target="_blank" rel="noopener noreferrer" class="vt-meta-pill gui-link"><span class="material-symbols-outlined" aria-hidden="true">open_in_new</span> Open in VirusTotal</a>` : ''}
                    </div>
                </div>
                ${VT.bar(t)}
                ${label || tags.length ? `<div class="vt-threat-tags">${label ? `<span class="vt-threat-pill family" title="Suggested by VirusTotal, not a confirmed family">Suggested threat label: ${esc(label)}</span>` : ''}${tags.map(tag => `<span class="vt-threat-pill tag" title="VirusTotal tag">${esc(tag)}</span>`).join('')}</div>` : ''}
                ${VT.engineList(t)}
            </div></div>`;
    };

    const RESULT_SOURCE_ORDER = [



        'VirusTotal', 'ThreatFox', 'MalwareBazaar', 'YARAify', 'AlienVault OTX', 'Triage Sandbox',



        'Hybrid Analysis', 'Kaspersky TIP', 'AbuseIPDB', 'ThreatBook',



        'ORKL CTI', 'RansomLook', 'Ransomware.live',



        'Silent Push', 'Driftnet', 'Pulsedive', 'Shodan', 'Censys', 'Netlas', 'ZoomEye', 'Etugen', 'Validin', 'FOFA',



        'DNSDumpster', 'URLScan.io', 'GreyNoise', 'LeakIX',



        'MalShare', 'Malware.News', 'GitHub Code Search', 'GitHub Threat Intel Repos',



        'Internet Archive', 'Common Crawl', 'Twitter/X', 'Local Yara Rules', 'Local RSS',



        'URLhaus', 'URLScan Download Sources', 'CyberBriefing', 'ThreatMiner', 'RIPEstat',



        'PhishStats', 'OpenPhish',



        'SANS ISC', 'MISP Galaxy', 'CTI Articles', 'CTI Article Mentions',



        'Passive DNS', 'Infrastructure', 'Reputation Feeds'



    ];







    const SOURCE_DISPLAY_NAMES = {



        'AbuseIPDB': 'AbuseIPDB',



        'AlienVault OTX': 'AlienVault OTX',



        'Censys': 'Censys',

        'Netlas': 'Netlas',

        'ZoomEye': 'ZoomEye',



        'CTI Article Mentions': 'CTI Article Mentions',



        'CTI Articles': 'CTI Articles',



        'Common Crawl': 'Common Crawl',



        'CyberBriefing': 'CyberBriefing',



        'DNSDumpster': 'DNSDumpster',



        'Driftnet': 'Driftnet',



        'Etugen': 'Etugen',



        'FOFA': 'FOFA',



        'GitHub Code Search': 'GitHub',



        'GitHub Threat Intel Repos': 'GitHub Repos',



        'GreyNoise': 'GreyNoise',



        'Hybrid Analysis': 'Hybrid Analysis',



        'Infrastructure': 'Infrastructure',



        'Internet Archive': 'Internet Archive',



        'Kaspersky TIP': 'Kaspersky TIP',



        'LeakIX': 'LeakIX',



        'Local RSS': 'Local RSS',



        'Local Yara Rules': 'Local Yara Rules',



        'MISP Galaxy': 'Other MISP Galaxy Matches',



        'MalShare': 'MalShare',



        'Malware.News': 'Malware.News',



        'MalwareBazaar': 'MalwareBazaar',



        'ORKL CTI': 'ORKL CTI',



        'OpenPhish': 'OpenPhish',



        'Passive DNS': 'Passive DNS',






        'PhishStats': 'PhishStats',



        'Pulsedive': 'Pulsedive',



        'RIPEstat': 'RIPEstat',



        'RansomLook': 'RansomLook',



        'Ransomware.live': 'Ransomware.live',



        'Reputation Feeds': 'Reputation Feeds',



        'SANS ISC': 'SANS ISC',



        'Shodan': 'Shodan',



        'Silent Push': 'Silent Push',



        'ThreatBook': 'ThreatBook Community',



        'ThreatFox': 'ThreatFox',



        'ThreatMiner': 'ThreatMiner',



        'Triage Sandbox': 'Triage Sandbox',



        'Twitter/X': 'Twitter/X',



        'URLScan Download Sources': 'URLScan Downloads',



        'URLScan.io': 'URLScan.io',



        'URLhaus': 'URLhaus',



        'Validin': 'Validin',



        'VirusTotal': 'VirusTotal',



        'YARAify': 'YARAify'



    };







    const formatResultSourceLabel = (sourceName) => {



        if (!sourceName) return '';



        if (SOURCE_DISPLAY_NAMES[sourceName]) return SOURCE_DISPLAY_NAMES[sourceName];



        return String(sourceName)



            .replace(/[_-]+/g, ' ')



            .split(/\s+/)



            .filter(Boolean)



            .map(word => word.split('.').map(part => (



                part ? part.charAt(0).toUpperCase() + part.slice(1).toLowerCase() : part



            )).join('.'))



            .join(' ');



    };







    const getResultSourceName = (titleText) => {



        const lower = titleText.toLowerCase();
        if (/^(?:loading )?tweetfeed\b/.test(lower)) return 'TweetFeed';



        if (titleText.startsWith('VirusTotal ') || lower.includes('virustotal')) return 'VirusTotal';



        if (titleText.startsWith('MalwareBazaar ') || lower.includes('malwarebazaar')) return 'MalwareBazaar';



        if (titleText.startsWith('YARAify') || lower.includes('yaraify')) return 'YARAify';



        if (titleText.startsWith('ThreatFox') || lower.includes('threatfox')) return 'ThreatFox';



        if (titleText.startsWith('AlienVault OTX') || lower.includes('alienvault') || (lower.includes('otx') && !lower.includes('kaspersky'))) return 'AlienVault OTX';



        if (titleText.startsWith('RansomLook') || lower.includes('ransomlook')) return 'RansomLook';



        if (titleText.startsWith('Ransomware.live') || lower.includes('rwlive')) return 'Ransomware.live';



        if (titleText.startsWith('GitHub Threat Intel') || lower.includes('github_repos')) return 'GitHub Threat Intel Repos';



        if (titleText.startsWith('GitHub') || lower.includes('github')) return 'GitHub Code Search';



        if (titleText.startsWith('Local RSS') || lower.includes('local rss') || lower === 'local rss mentions') return 'Local RSS';



        if (titleText.startsWith('Local Yara') || lower.includes('yara_forge') || lower.includes('local yara')) return 'Local Yara Rules';



        if (titleText.startsWith('URLScan Download Sources') || lower.includes('urlscan download')) return 'URLScan Download Sources';



        if (titleText.startsWith('URLScan') || lower.includes('urlscan')) return 'URLScan.io';



        if (titleText.startsWith('ORKL') || lower.includes('orkl')) return 'ORKL CTI';



        if (titleText.startsWith('Triage') || lower.includes('triage')) return 'Triage Sandbox';



        if (titleText.startsWith('Silent Push') || lower.includes('silentpush') || lower.includes('silent push')) return 'Silent Push';



        if (titleText.startsWith('Pulsedive') || lower.includes('pulsedive')) return 'Pulsedive';



        if (titleText.startsWith('Driftnet') || lower.includes('driftnet')) return 'Driftnet';



        if (titleText.startsWith('Kaspersky') || titleText.startsWith('Kaspersky TIP') || lower.includes('kaspersky')) return 'Kaspersky TIP';



        if (titleText.startsWith('ThreatBook') || lower.includes('threatbook')) return 'ThreatBook';



        if (titleText.startsWith('CIRCL Hashlookup') || lower.includes('circl hashlookup')) return 'CIRCL Hashlookup';



        if (titleText.startsWith('AbuseIPDB') || lower.includes('abuseipdb')) return 'AbuseIPDB';



        if (titleText.startsWith('Shodan') || lower.includes('shodan')) return 'Shodan';



        if (titleText.startsWith('Censys') || lower.includes('censys')) return 'Censys';

        if (titleText.startsWith('Netlas')) return 'Netlas';

        if (titleText.startsWith('ZoomEye')) return 'ZoomEye';



        if (titleText.startsWith('Etugen') || lower.includes('etugen')) return 'Etugen';



        if (titleText.startsWith('Validin') || lower.includes('validin')) return 'Validin';



        if (titleText.startsWith('FOFA') || lower.includes('fofa')) return 'FOFA';



        if (titleText.startsWith('DNSDumpster') || lower.includes('dnsdumpster')) return 'DNSDumpster';



        if (titleText.startsWith('MalShare') || lower.includes('malshare')) return 'MalShare';



        if (titleText.startsWith('Malware.News') || lower.includes('malware.news') || lower.includes('malware_news')) return 'Malware.News';



        if (titleText.startsWith('Twitter') || lower.includes('twitter')) return 'Twitter/X';



        if (titleText.startsWith('Internet Archive') || lower.includes('internet archive')) return 'Internet Archive';



        if (titleText.startsWith('CyberBriefing') || lower.includes('cyberbriefing') || lower.includes('cb -') || lower.includes('loading cb')) return 'CyberBriefing';



        if (titleText.startsWith('Hybrid Analysis') || lower.includes('hybrid analysis') || lower.includes('ha -') || lower.includes('loading ha') || lower.includes('hybrid-analysis')) return 'Hybrid Analysis';



        if (titleText.startsWith('ThreatMiner') || lower.includes('threatminer')) return 'ThreatMiner';



        if (titleText.startsWith('URLhaus') || titleText.startsWith('Urlhaus') || lower.includes('urlhaus')) return 'URLhaus';



        if (titleText.startsWith('crt.sh')) return 'crt.sh';
        if (titleText.startsWith('Network Intelligence') || titleText.startsWith('RIPEstat') || lower.includes('ripestat') || (lower.includes('network intelligence') && lower.includes('ripe'))) return 'RIPEstat';



        if (titleText.startsWith('GreyNoise') || lower.includes('greynoise')) return 'GreyNoise';



        if (titleText.startsWith('LeakIX') || lower.includes('leakix')) return 'LeakIX';



        if (titleText.startsWith('Common Crawl') || lower.includes('common crawl') || lower.includes('commoncrawl')) return 'Common Crawl';



        if (titleText.startsWith('SANS ISC') || lower.includes('sans isc') || lower.includes('sans')) return 'SANS ISC';



        if (titleText.startsWith('MISP Galaxy') || lower.includes('misp galaxy') || lower.includes('misp_galaxy')) return 'MISP Galaxy';



        if (titleText.startsWith('AOF Intelligence')) return 'AOF Intelligence';
        if (titleText.startsWith('C2 & Attack Tool Exposure')) return 'C2 & Attack Tool Exposure';
        if (titleText.startsWith('Threat Actor') || lower.includes('threat_actor_knowledge')) return 'Threat Actor';



        if (titleText.startsWith('Malware & Tools') || lower.includes('malware_tools_knowledge')) return 'Malware & Tools';



        if (titleText.startsWith('Ransomware Monitor YARA') || lower.includes('ransom_yara_explorer')) return 'Ransomware Monitor YARA';



        if (titleText.startsWith('Vulnerability Intelligence') || lower.includes('vulnerability_intel')) return 'Vulnerability Intelligence';



        if (titleText.startsWith('X Monitor') || lower.includes('x_monitor')) return 'X Monitor';



        if (titleText.startsWith('CTI Article Mentions') || lower.includes('cti article mentions') || lower.includes('cti_mentions')) return 'CTI Article Mentions';



        if (titleText.startsWith('CTI Articles') || lower.includes('cti articles') || lower.includes('cti_articles')) return 'CTI Articles';






        if (titleText.startsWith('PhishStats') || lower.includes('phishstats')) return 'PhishStats';



        if (titleText.startsWith('OpenPhish') || lower.includes('openphish')) return 'OpenPhish';



        if (titleText.startsWith('Passive DNS') || lower.includes('passive dns')) return 'Passive DNS';



        if (titleText.startsWith('Infrastructure') || lower === 'infrastructure') return 'Infrastructure';



        if (titleText.startsWith('Reputation Feeds') || lower.includes('reputation feeds') || lower.includes('rep_feeds')) return 'Reputation Feeds';



        if (lower.includes('rss')) return 'Local RSS';



        return titleText;



    };







    const getResultStatusRank = (card) => {
        if (card.dataset.providerState) return ({ findings: 0, processing: 1, 'no-findings': 2, disabled: 2, error: 3 })[card.dataset.providerState];
        if (card.classList.contains('no-data-placeholder')) return 2;
        // Only short cards are read as a message. A report can quote "error:" or "no ... found".
        const full = (card.textContent || '').toLowerCase(), text = full.length < 400 ? full : full.slice(0, 80);
        const hasError = !!card.querySelector('.ioc-result-issue') || full.includes('lookup error:') || full.includes('failed to fetch:') || text.includes(' error:');
        const hasStructuredFindings = !!card.querySelector('table tbody tr, .mb-card, .pivot-link, .ioc-evidence-row, .tag-list a, .vt-table tr, pre.json-view, .vt-detection-card, .vt-engine-chip, .vt-details-grid, .vt-explorer-hub, .yara-rule-result');

        // If card already has structured findings, it is a finding regardless of any secondary loading spinner
        if (hasStructuredFindings) return 0;
        if (hasError) return 3;

        // Pending or in-flight placeholders
        const isProcessing = card.classList.contains('pending-intel-card') ||
            !!card.querySelector('.mantis-spin, .spinner') ||
            /\b(loading|processing|fetching|searching|querying|syncing)\b/.test(text);

        if (isProcessing) return 1;

        const emptyBlocks = Array.from(card.querySelectorAll('.hash-intel-empty'));
        const hasOnlyEmptyState = emptyBlocks.length > 0 && !hasStructuredFindings;
        const hasNoDataText = !hasStructuredFindings && (text.includes('no data') || text.includes('not found') || text.includes('no results found') || (text.includes('no ') && text.includes(' found')));

        if (hasOnlyEmptyState || hasNoDataText) return 2;
        return 0;
    };







    const resultCardState = card => {
        if (card.dataset.providerStatus) return { status: card.dataset.providerStatus, message: card.dataset.providerMessage || '' };
        const known = { findings: 'results', processing: 'loading', 'no-findings': 'empty', disabled: 'key', error: 'error' }[card.dataset.providerState];
        const status = known || ['results', 'loading', 'empty', 'error'][getResultStatusRank(card)];
        if (status !== 'error') return { status, message: '' };
        const message = (card.querySelector('.hash-intel-empty, .ioc-result-issue') || card).textContent.trim().slice(0, 500);
        const kind = IocSearch.classifyMessage(message);
        return { status: kind === 'empty' ? 'error' : kind, message };
    };
    const getResultSourceRank = (titleText) => {



        const groupName = getResultSourceName(titleText);



        const idx = RESULT_SOURCE_ORDER.indexOf(groupName);



        return idx === -1 ? RESULT_SOURCE_ORDER.length : idx;



    };







    const getResultCards = (wrapper) => Array.from(wrapper.querySelectorAll(
        ':scope > .intel-card, :scope > .result-evidence-stack > .intel-card'
    ));

    const ensureResultEvidenceStack = (wrapper) => {
        let stack = wrapper.querySelector(':scope > .result-evidence-stack');
        if (!stack) {
            stack = document.createElement('div');
            stack.className = 'result-evidence-stack';
            stack.setAttribute('role', 'region');
            stack.setAttribute('aria-label', 'Selected source results');
            wrapper.appendChild(stack);
        }
        return stack;
    };

    const sortResultCards = (wrapper) => {



        const cards = getResultCards(wrapper);



        // The order never depends on the state, so nothing moves while sources finish.
        const before = cards.slice();
        cards.sort((a, b) => {
            const titleA = cardTitle(a);
            const titleB = cardTitle(b);
            return getResultSourceRank(titleA) - getResultSourceRank(titleB) || (a.dataset.order || 0) - (b.dataset.order || 0) || titleA.localeCompare(titleB);
        });



        const stack = ensureResultEvidenceStack(wrapper);
        if (cards.some((card, i) => card !== before[i] || card.parentElement !== stack)) cards.forEach(card => stack.appendChild(card));
    };







    const getResultIndicatorLabel = (data, index = 0) => {



        if (typeof data === 'string') return data;



        return data?.indicator || data?.keyword || data?.query || `Result ${Number(index) + 1}`;



    };







    const KEYWORD_TYPE_LABELS = Object.fromEntries(KEYWORD_TYPE_OPTIONS.map(([value, label]) => [value, label]));



    const getResultTypeLabel = (data) => {



        const type = data?.type || currentTab || 'lookup';



        if (type === 'ip') return 'IP Lookup';



        if (type === 'infra') return 'Infra Search';



        if (type === 'keyword') {



            const qt = data?.query_type || activeKeywordType || 'all';



            const label = KEYWORD_TYPE_LABELS[qt];



            return label && qt !== 'all' ? `Keyword Search · ${label}` : 'Keyword Search';



        }



        if (type === 'ransomware' || type === 'ransomware_dashboard') return 'Ransomware Intelligence';



        if (type === 'ta') return 'Threat Actor';



        if (type === 'ktip-ta') return 'Kaspersky TIP Threat Actor';



        return `${String(type).charAt(0).toUpperCase()}${String(type).slice(1)} Lookup`;



    };







    const updateResultEntryStatus = (index, wrapper) => IocSearch.updateSummary(wrapper);



    function ensureResultEntryHeader(wrapper, data, index, status = null) {
        let header = wrapper.querySelector(':scope > .result-entry-header');
        if (!header) {
            header = document.createElement('div');
            header.className = 'result-entry-header';
            header.innerHTML = IocSearch.summaryShell(data?.type);
            wrapper.prepend(header);
        }
        header.querySelector('.result-entry-type').textContent = data?.type === 'keyword' ? getResultTypeLabel(data) : IocSearch.typeLabel(data?.type, data?.hash_algorithm);
        header.querySelector('.result-entry-title').textContent = getResultIndicatorLabel(data, index);
        if (status) {
            header.querySelector('.result-entry-status').dataset.state = status.key;
            header.querySelector('.result-entry-status').textContent = status.label;
            header.querySelectorAll('[data-ioc-act]:not([data-ioc-act="copy"])').forEach(button => { button.disabled = true; });
        }
        return header;
    }



    function ensureResultNavGroup(index, data, statusKey = 'success') {



        return null;



    }







    function renderLookupErrorResult(indicator, error, index = 0, type = currentTab) {



        const wrapper = document.createElement('div');



        wrapper.id = `result-item-${index}`;



        wrapper.className = 'result-block';



        ensureResultEntryHeader(wrapper, { indicator, type }, index, { key: 'failed', label: 'Not started' });



        const card = document.createElement('div');



        card.className = 'error-card';



        card.innerHTML = `



            <span class="material-symbols-outlined" style="font-size: 1.5rem;" aria-hidden="true">warning</span>



            <div><strong>Lookup not started.</strong> ${esc(error || 'Unknown error')}</div>



        `;



        wrapper.appendChild(card);



        resultsContainer.appendChild(wrapper);






        return wrapper;



    }







    /** Heading of a card without the name of its icon, which is text in the page. */
    function cardTitle(card) {
        if (card.dataset.cardTitle) return card.dataset.cardTitle;
        return [...(card.querySelector('h3')?.childNodes || [])].filter(node => !node.classList?.contains('material-symbols-outlined')).map(node => node.textContent).join('').trim();
    }

    const resultRows = new WeakMap();
    const RESULT_STATE_ORDER = ['results', 'loading', 'pending', 'error', 'rate', 'timeout', 'key', 'cancelled', 'empty', 'manual', 'skipped'];
    const rebuildResultSubNav = (index, wrapper) => {
        if (renderingSource) return; // the source is still adding its cards
        let nav = wrapper.querySelector(':scope > .result-source-tabs');
        if (!nav) {
            nav = document.createElement('div');
            nav.className = 'result-source-tabs';
            nav.setAttribute('role', 'navigation');
            nav.setAttribute('aria-label', 'Providers');
            wrapper.querySelector(':scope > .result-entry-header')?.after(nav);
            if (!nav.parentElement) wrapper.prepend(nav);
        }
        if (!wrapper.dataset.sourcesComplete) wrapper.dataset.sourcesComplete = 'true';

        const run = IocSearch.runFor(wrapper), groups = new Map();
        getResultCards(wrapper).forEach(card => {
            if (!card.id) card.id = `card-${Math.random().toString(36).slice(2, 11)}`;
            const title = cardTitle(card), id = card.dataset.sourceId || '';
            if (!title) return;
            const name = id ? sourceLabel(id) : getResultSourceName(title), state = resultCardState(card);
            card.dataset.source = name;
            const rank = RESULT_STATE_ORDER.indexOf(state.status), group = groups.get(name);
            const mentions = Number(card.querySelector('[data-article-mentions]')?.dataset.articleMentions || 0);
            if (!group) groups.set(name, { name, id, label: id ? name : formatResultSourceLabel(name), order: getResultSourceRank(name), rank, ...state, mentions });
            else {
                group.mentions += mentions;
                if (rank < group.rank) Object.assign(group, { rank, ...state });
            }
        });
        const rows = [...groups.values()].sort((a, b) => a.order - b.order || a.label.localeCompare(b.label));
        rows.forEach(row => {
            row.icon = findSource(row.id)?.icon;
            row.detail = row.mentions ? IocSearch.plural(row.mentions, 'article mention') : ['results', 'loading', 'pending'].includes(row.status) ? '' : IocSearch.explain(row.status, row.message, row.label);
        });
        resultRows.set(wrapper, new Map(rows.map(row => [row.name, row])));
        IocSearch.updateNav(nav, index, rows);
        restoreProviderAiNotes(index, wrapper);
        nav.hidden = !rows.length;
        wrapper.classList.toggle('ioc-result-workspace', rows.length > 0);

        // The first provider with records opens once. After that only the analyst changes the selection.
        let selected = wrapper.dataset.activeSource;
        if (!groups.has(selected)) {
            selected = (rows.find(row => row.status === 'results') || (run?.state === 'running' ? null : rows[0]))?.name || '';
        }
        activateResultSourceTab(index, selected, false, wrapper);
        wrapper.querySelectorAll('.vt-relations-explorer').forEach(explorer => {
            if (run?.restoredAt) offerRelations(explorer);
        });
        IocSearch.updateSummary(wrapper);
    };

    /** A saved lookup contacts VirusTotal only after an explicit request, so its unloaded categories have a button. */
    const offerRelations = explorer => explorer.querySelectorAll('.vt-rel-pane:not([data-loaded])').forEach(pane => {
        const name = explorer.querySelector(`[data-target="${pane.id}"]`)?.dataset.name || 'relation';
        if (!pane.querySelector('[data-ioc-act]') && !pane.dataset.loading) pane.innerHTML = `<div class="ioc-state-body"><div><p>${esc(name)}: not part of this saved lookup. Loading sends one request to VirusTotal.</p><button type="button" class="sigma-btn-secondary hd-small" data-ioc-act="relations">Load relation</button></div></div>`;
    });

    const activateResultSourceTab = (index, sourceName, shouldScroll = false, wrapper = document.getElementById(`result-item-${index}`)) => {
        if (!wrapper) return;
        wrapper.dataset.activeSource = sourceName;
        if (wrapper.isConnected) activeSourceTabs.set(String(index), sourceName);
        getResultCards(wrapper).forEach(card => {
            card.style.display = sourceName && card.dataset.source === sourceName ? '' : 'none';
        });
        wrapper.querySelectorAll('.result-source-tab').forEach(tab => {
            const selected = tab.dataset.source === sourceName;
            tab.classList.toggle('active-sub', selected);
            tab.setAttribute('aria-pressed', String(selected));
        });
        const stack = ensureResultEvidenceStack(wrapper), row = resultRows.get(wrapper)?.get(sourceName), run = IocSearch.runFor(wrapper);
        let head = stack.querySelector(':scope > .ioc-provider-head');
        if (!head) {
            head = document.createElement('div');
            head.className = 'ioc-provider-head';
            stack.prepend(head);
        }
        head.hidden = !row && !run;
        const html = row ? IocSearch.providerHead(row, run?.state === 'running' ? { ...run.sources.get(row.id), busy: true } : run?.sources.get(row.id))
            : head.hidden ? '' : '<span class="material-symbols-outlined ms-spin" aria-hidden="true">progress_activity</span><p>Collecting. The first provider with records opens here.</p>';
        if (head._html !== html) { head._html = html; head.innerHTML = html; }
        head.dataset.sourceId = row?.id || '';
        if (shouldScroll) wrapper.scrollIntoView({ behavior: 'smooth', block: 'start' });
    };



    const providerAiSlug = (value) => String(value || '')



        .toLowerCase()



        .replace(/[^a-z0-9]+/g, '-')



        .replace(/^-+|-+$/g, '')



        .slice(0, 120) || 'source';







    const getResultByIndex = (index) => Array.isArray(currentResults)



        ? (currentResults[Number(index)] || null)



        : currentResults;







    const getProviderAiStore = (index) => {



        const result = getResultByIndex(index);



        if (!result || typeof result !== 'object') return null;






        return result.ai_notes && typeof result.ai_notes === 'object' ? result.ai_notes : null;



    };







    const providerAiSourceKey = (sourceName) => `${providerAiSlug(sourceName)}__source`;







    const providerAiInlineMarkdown = (text) => esc(text)



        .replace(/`([^`]+)`/g, '<code>$1</code>')



        .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')



        .replace(/\*([^*]+)\*/g, '<em>$1</em>');







    const providerAiRenderText = (text) => {



        const clean = String(text || '').replace(/\r\n/g, '\n').trim();



        if (!clean) return '';



        const lines = clean.split('\n');



        const parts = [];



        let listType = null;



        const closeList = () => {



            if (listType) {



                parts.push(`</${listType}>`);



                listType = null;



            }



        };



        lines.forEach(rawLine => {



            const line = rawLine.trim();



            if (!line) {



                closeList();



                return;



            }



            const heading = line.match(/^(#{1,4})\s+(.+)$/);



            if (heading) {



                closeList();



                const level = Math.min(6, 4 + heading[1].length);



                parts.push(`<h${level}>${providerAiInlineMarkdown(heading[2])}</h${level}>`);



                return;



            }



            const bullet = line.match(/^[-*•]\s+(.+)$/);



            if (bullet) {



                if (listType !== 'ul') {



                    closeList();



                    listType = 'ul';



                    parts.push('<ul>');



                }



                parts.push(`<li>${providerAiInlineMarkdown(bullet[1])}</li>`);



                return;



            }



            const numbered = line.match(/^\d+[.)]\s+(.+)$/);



            if (numbered) {



                if (listType !== 'ol') {



                    closeList();



                    listType = 'ol';



                    parts.push('<ol>');



                }



                parts.push(`<li>${providerAiInlineMarkdown(numbered[1])}</li>`);



                return;



            }



            closeList();



            parts.push(`<p>${providerAiInlineMarkdown(line)}</p>`);



        });



        closeList();



        return `<div class="provider-ai-text">${parts.join('')}</div>`;



    };







    const providerAiRenderNote = (note) => {



        if (!note || typeof note !== 'object') return '';



        const sections = [];



        if (note.summary) {



            sections.push(`<section><h4><span class="material-symbols-outlined" aria-hidden="true">auto_awesome</span> Summary</h4>${providerAiRenderText(note.summary)}</section>`);



        }



        if (note.pivots) {



            sections.push(`<section><h4><span class="material-symbols-outlined" aria-hidden="true">alt_route</span> Recommended Pivots</h4>${providerAiRenderText(note.pivots)}</section>`);



        }



        if (!sections.length) return '';



        const updated = note.updated_at ? `<div class="provider-ai-updated">Saved ${esc(new Date(note.updated_at).toLocaleString())}</div>` : '';



        return `<div class="provider-ai-note">${sections.join('')}${updated}</div>`;



    };







    const restoreProviderAiNotes = (index, wrapper) => {
        const notes = getProviderAiStore(index) || {};
        const shownSources = new Set();
        for (const card of getResultCards(wrapper)) {
            card.querySelector(':scope > .provider-ai-card-panel')?.remove();
            const source = card.dataset.source;
            const note = notes[providerAiSourceKey(source)] || notes[providerAiSourceKey(getResultSourceName(cardTitle(card)))];
            if (!source || !note || shownSources.has(source)) continue;
            shownSources.add(source);
            const panel = document.createElement('div');
            panel.className = 'provider-ai-card-panel';
            panel.innerHTML = providerAiRenderNote(note);
            card.appendChild(panel);
        }
    };

    let renderingSource = '', renderingAt = 0; // provider whose cards are being created
    const createIntelCard = (titleText, iconClass, innerHtml) => {



        const card = document.createElement('div');



        card.className = 'intel-card';
        if (renderingSource) card.dataset.sourceId = renderingSource;
        // AI requests leave these cards out. Reputation Feeds and C2 exposure mark their own records.
        if (window.MantisUtils.aiWithheld(renderingSource) || window.MantisUtils.aiWithheld(titleText)) card.dataset.aiWithheld = '';

        // The remaining provider views share a calmer result layout. Keep the
        // already reviewed cards on their existing source-specific styling.
        if (/^(?:ThreatFox|MalwareBazaar|YARAify|Hybrid Analysis|MalShare|Ransomware\.live|Silent Push|Shodan|Censys|Netlas|ZoomEye|Etugen|FOFA|DNSDumpster|URLScan|LeakIX|MISP Intelligence|Local RSS|CTI Article Mentions|GitHub|Internet Archive|Common Crawl|Twitter|URLhaus|CyberBriefing|ThreatMiner|Passive DNS|Infrastructure|crt\.sh|RIPEstat|NetAPI|ThreatActorUsernames)/.test(titleText)) {
            card.classList.add('intel-card--refined');
        }



        const title = document.createElement('h3');



        title.innerHTML = `<span class="material-symbols-outlined" aria-hidden="true">${iconClass}</span> ${titleText}`;



        card.appendChild(title);



        const content = document.createElement('div');



        content.className = 'intel-card-body';



        content.innerHTML = innerHtml;



        card.appendChild(content);



        return card;



    };














    const renderGithubIocPivots = (iocs = {}) => {



        const parts = [];



        const addLookup = (type, values) => (values || []).slice(0, 12).forEach(value => {



            parts.push(`<a href="#" class="pivot-link" data-type="${esc(type)}" data-indicator="${esc(value)}" style="color:var(--accent); text-decoration:none; border-bottom:1px dashed var(--accent); font-family:var(--font-mono); font-size:0.72rem; word-break:break-all;">${esc(value)}</a>`);



        });



        addLookup('domain', iocs.domains);



        addLookup('ip', iocs.ips);



        addLookup('url', iocs.urls);



        addLookup('hash', iocs.hashes);



        (iocs.cves || []).slice(0, 12).forEach(value => {



            parts.push(`<a href="#" class="pivot-keyword-link" data-kw="${esc(value)}" data-kwtype="cve" style="color:var(--accent); text-decoration:none; border-bottom:1px dashed var(--accent); font-family:var(--font-mono); font-size:0.72rem;">${esc(value)}</a>`);



        });



        return parts.length



            ? `<div style="display:flex; flex-wrap:wrap; gap:6px; margin-top:2px;"><span style="color:var(--text-muted); font-size:0.72rem; font-weight:700;">Text references, not verified:</span>${parts.join('')}</div>`



            : '';



    };







    const githubActionButton = (kind, label, attrs = {}) => {



        const attrStr = Object.entries(attrs)



            .filter(([, value]) => value !== undefined && value !== null && value !== '')



            .map(([key, value]) => `data-${key.replace(/[A-Z]/g, m => '-' + m.toLowerCase())}="${esc(String(value))}"`)



            .join(' ');



        return `<button class="github-load btn-secondary" data-kind="${esc(kind)}" ${attrStr} style="padding:5px 9px; font-size:0.72rem;"><span class="material-symbols-outlined" aria-hidden="true">code</span> ${esc(label)}</button>`;



    };







    const renderPdnsMerged = (sources) => {



        // Cross-provider PDNS: one relationship, every provenance kept.



        const byKey = new Map();



        sources.forEach(({ label, recs }) => {



            (recs || []).forEach(r => {



                const key = `${(r.domain || '').toLowerCase()}|${(r.ip || '')}|${(r.record_type || '').toUpperCase()}`;



                if (!byKey.has(key)) byKey.set(key, { domain: r.domain || '', ip: r.ip || '', record_type: (r.record_type || '').toUpperCase() || 'A', provs: [] });



                byKey.get(key).provs.push({ label, first: r.first_seen || '', last: r.last_seen || '', count: r.observation_count ?? '' });



            });



        });



        if (!byKey.size) return '';



        const rows = [...byKey.values()].map(e => {



            const prov = e.provs.map(p => `${esc(p.label)}${p.first || p.last ? ` (${esc([p.first, p.last].filter(Boolean).join(' – '))})` : ''}`).join(', ');



            return `<div class="vt-engine-row"><span style="font-family:var(--font-mono);">${esc(e.domain || '')}${e.domain && e.ip ? ' <span class="material-symbols-outlined ms-xs" aria-hidden="true">arrow_forward</span> ' : ''}${esc(e.ip || '')}</span><span style="font-size:0.72rem; color:var(--text-muted);">${esc(e.record_type)} · ${prov}</span></div>`;



        });



        return `<div style="font-size:0.68rem; font-weight:700; letter-spacing:1px; color:var(--text-muted); margin-bottom:6px;">PASSIVE DNS (MERGED)</div>${renderIocProgressiveRows(rows, 12, 'observations')}`



            + b1Note('PDNS relationships are historical observations, not maliciousness.');



    };














    // Show a manageable first set while keeping every returned record available in the page.
    const renderIocProgressiveRows = (rows, preview = 8, label = 'records') => {
        if (rows.length <= preview) return `<div class="ioc-evidence-list">${rows.join('')}</div>`;
        return `<div class="ioc-evidence-list">${rows.slice(0, preview).join('')}</div>
            <details class="ioc-more-results"><summary>Show ${rows.length - preview} more ${esc(label)} (${rows.length} total)</summary>
            <div class="ioc-evidence-list">${rows.slice(preview).join('')}</div></details>`;
    };

    const renderInfraMerged = (oses) => {



        // One normalized infrastructure view; provenance per row.



        const byKey = new Map();



        oses.forEach(({ label, list }) => {



            (list || []).forEach(o => {



                const key = `${o.ip || ''}|${o.port || ''}|${o.protocol || ''}|${o.service || ''}`;



                if (!byKey.has(key)) byKey.set(key, { ...o, provs: [] });



                byKey.get(key).provs.push(label);



            });



        });



        if (!byKey.size) return '';



        const rows = [...byKey.values()].map(e => {



            const prov = [...new Set(e.provs)].join(', ');



            return `<div class="vt-engine-row"><span style="font-family:var(--font-mono);">${esc([e.ip, e.port].filter(Boolean).join(':'))} ${esc([e.service, e.product, e.version].filter(Boolean).join(' '))}</span><span style="font-size:0.72rem; color:var(--text-muted);">${esc([e.protocol, prov, e.observed_at].filter(Boolean).join(' · '))}</span></div>`;



        });



        return `<div style="font-size:0.68rem; font-weight:700; letter-spacing:1px; color:var(--text-muted); margin-bottom:6px;">INFRASTRUCTURE (MERGED)</div>${renderIocProgressiveRows(rows, 12, 'observations')}`



            + `<div style="font-size:0.72rem; color:var(--text-muted); margin-top:8px;">Historical observations — not proof ports are open now.</div>`;



    };







    const renderGithub = (data) => {



        if (data?.user) return renderGithubLazy('user', data);



        if (data?.organization) return renderGithubLazy('org', data);



        if (data?.repository && (data.languages || data.contributors || data.releases)) return renderGithubLazy('repo', data);



        return data?.error ? renderError(data.error) : window.IocGithub.html(data, 'github') || renderNoData('No GitHub search results found');



    };







    const renderGithubRepos = (data) => data?.error ? renderError(data.error) : window.IocGithub.html(data, 'github_repos') || renderNoData('No matches in the configured GitHub repositories');







    const renderGithubRepoList = (repos = []) => {



        if (!repos.length) return renderNoData('No GitHub repositories found');



        return `<div style="display:flex; flex-direction:column; gap:8px;">${repos.slice(0, 30).map(repo => {



            const fullName = repo.full_name || repo.repository || repo.name || '';



            const target = `gh-lazy-${Math.random().toString(36).slice(2)}`;



            return `<div style="border:1px solid var(--border); border-radius:6px; padding:10px; background:rgba(255,255,255,0.03);">



                <div><a href="${esc(MantisUtils.safeUrl(repo.url) || '#')}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); font-weight:700; text-decoration:none;">${esc(fullName || 'Repository')}</a></div>



                ${repo.description ? `<div style="font-size:0.78rem; color:var(--text-muted); margin-top:4px;">${esc(repo.description)}</div>` : ''}



                <div style="display:flex; flex-wrap:wrap; gap:6px; margin-top:6px;">



                    ${repo.language ? `<span style="font-size:0.7rem; background:rgba(255,255,255,0.06); padding:2px 6px; border-radius:4px;">${esc(repo.language)}</span>` : ''}



                    ${repo.stars !== undefined && repo.stars !== null ? `<span style="font-size:0.7rem; color:var(--text-muted);">Stars ${esc(String(repo.stars))}</span>` : ''}



                    ${repo.updated_at ? `<span style="font-size:0.7rem; color:var(--text-muted);">Updated ${esc(new Date(repo.updated_at).toLocaleDateString())}</span>` : ''}



                </div>



                ${fullName ? `<div style="margin-top:8px;">${githubActionButton('repo', 'Repository Details', { repo: fullName, target })}</div><div id="${target}"></div>` : ''}



            </div>`;



        }).join('')}</div>`;



    };







    const renderGithubLazy = (kind, data) => {



        if (data.error) return renderError(data.error);



        const kv = (rows) => {



            const body = rows



                .filter(([, value]) => value !== undefined && value !== null && value !== '' && !(Array.isArray(value) && !value.length))



                .map(([label, value]) => `<tr><td style="width:145px; color:var(--text-muted);">${esc(label)}</td><td style="word-break:break-word;">${value}</td></tr>`)



                .join('');



            return body ? `<table class="vt-table"><tbody>${body}</tbody></table>` : '';



        };



        if (kind === 'repo') {



            const repo = data.repository || {};



            const languageTotal = Object.values(data.languages || {}).reduce((sum, value) => sum + (Number(value) || 0), 0);



            const languages = Object.entries(data.languages || {}).slice(0, 10).map(([name, bytes]) => {



                const pct = languageTotal ? Math.round((Number(bytes) / languageTotal) * 100) : 0;



                return `<span style="font-size:0.72rem; background:rgba(255,255,255,0.06); padding:2px 6px; border-radius:4px;">${esc(name)} ${pct}%</span>`;



            }).join('');



            const contributors = (data.contributors || []).slice(0, 10).map(c => `<button class="github-load" data-kind="user" data-username="${esc(c.login)}" data-target="gh-user-${esc(c.login)}" style="background:none; border:none; color:var(--accent); cursor:pointer; padding:0; margin-right:8px;">${esc(c.login)}${c.contributions ? ` (${esc(String(c.contributions))})` : ''}</button><span id="gh-user-${esc(c.login)}"></span>`).join('');



            const releases = (data.releases || []).slice(0, 5).map(r => `<div style="border:1px solid var(--border); border-radius:6px; padding:8px; background:rgba(255,255,255,0.03);">



                <div style="font-weight:700;">${esc(r.name || r.tag || 'Release')}</div>



                <div style="font-size:0.72rem; color:var(--text-muted);">${esc(r.tag || '')}${r.published_at ? ` - ${esc(new Date(r.published_at).toLocaleDateString())}` : ''}${r.prerelease ? ' - prerelease' : ''}</div>



                ${r.notes ? `<div style="font-size:0.74rem; color:var(--text-muted); margin-top:4px; white-space:pre-wrap;">${esc(r.notes.slice(0, 600))}</div>` : ''}



                ${(r.assets || []).length ? `<div style="font-size:0.7rem; color:var(--text-muted); margin-top:4px;">Assets: ${esc(r.assets.map(a => a.name).filter(Boolean).join(', '))}</div>` : ''}



            </div>`).join('');



            const tags = (data.tags || []).slice(0, 10).map(t => `<span style="font-size:0.72rem; background:rgba(255,255,255,0.06); padding:2px 6px; border-radius:4px;">${esc(t.name)}${t.commit ? ` ${esc(t.commit)}` : ''}</span>`).join('');



            return `<div style="margin-top:10px; display:flex; flex-direction:column; gap:10px;">



                ${kv([



                ['Repository', `<a href="${esc(MantisUtils.safeUrl(repo.url) || '#')}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); text-decoration:none;">${esc(repo.full_name || '')}</a>`],



                ['Owner', repo.owner ? `<button class="github-load" data-kind="user" data-username="${esc(repo.owner)}" data-target="gh-owner-${esc(repo.owner)}" style="background:none; border:none; color:var(--accent); cursor:pointer; padding:0;">${esc(repo.owner)}</button><span id="gh-owner-${esc(repo.owner)}"></span>` : ''],



                ['Description', esc(repo.description || '')],



                ['Language', esc(repo.language || '')],



                ['Stars', esc(String(repo.stars ?? ''))],



                ['Forks', esc(String(repo.forks ?? ''))],



                ['Open Issues', esc(String(repo.open_issues ?? ''))],



                ['Default Branch', esc(repo.default_branch || '')],



                ['Updated', esc(repo.updated_at || '')],



                ['Pushed', esc(repo.pushed_at || '')]



            ])}



                ${languages ? `<div><strong style="color:var(--text-muted); font-size:0.78rem;">Languages</strong><div style="display:flex; flex-wrap:wrap; gap:6px; margin-top:5px;">${languages}</div></div>` : ''}



                ${repo.topics?.length ? `<div><strong style="color:var(--text-muted); font-size:0.78rem;">Topics</strong><div style="display:flex; flex-wrap:wrap; gap:6px; margin-top:5px;">${repo.topics.slice(0, 20).map(t => `<span style="font-size:0.72rem; background:rgba(255,255,255,0.06); padding:2px 6px; border-radius:4px;">${esc(t)}</span>`).join('')}</div></div>` : ''}



                ${contributors ? `<div><strong style="color:var(--text-muted); font-size:0.78rem;">Contributors</strong><div style="margin-top:5px; font-size:0.76rem;">${contributors}</div></div>` : ''}



                ${tags ? `<div><strong style="color:var(--text-muted); font-size:0.78rem;">Tags</strong><div style="display:flex; flex-wrap:wrap; gap:6px; margin-top:5px;">${tags}</div></div>` : ''}



                ${releases ? `<div><strong style="color:var(--text-muted); font-size:0.78rem;">Releases</strong><div style="display:flex; flex-direction:column; gap:6px; margin-top:5px;">${releases}</div></div>` : ''}



            </div>`;



        }



        if (kind === 'commits') {



            const commits = Array.isArray(data.commits) ? data.commits : [];



            if (!commits.length) return renderNoData('No GitHub commits found');



            return `<div style="margin-top:10px; display:flex; flex-direction:column; gap:8px;">${commits.map(c => {



                const target = `gh-commit-${esc(c.short_sha || Math.random().toString(36).slice(2))}`;



                return `<div style="border-left:2px solid var(--accent); padding-left:10px;">



                    <div style="font-family:var(--font-mono); font-size:0.75rem;"><a href="${esc(MantisUtils.safeUrl(c.url) || '#')}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); text-decoration:none;">${esc(c.short_sha || '')}</a> ${c.verified === true ? '<span style="color:#22c55e;">verified</span>' : c.verified === false ? '<span style="color:#f59e0b;">unverified</span>' : ''}</div>



                    <div style="font-size:0.78rem; white-space:pre-wrap;">${esc((c.message || '').split('\n')[0])}</div>



                    <div style="font-size:0.7rem; color:var(--text-muted);">${esc(c.author || 'Unknown author')} - ${esc(c.committed_date || c.authored_date || '')}</div>



                    ${githubActionButton('commit', 'Details', { repo: data.repository, sha: c.sha, target })}



                    <div id="${target}"></div>



                </div>`;



            }).join('')}</div>`;



        }



        if (kind === 'commit') {



            const c = data.commit || {};



            const files = (data.files || []).slice(0, 50).map(f => `<div style="font-size:0.72rem; border:1px solid var(--border); border-radius:5px; padding:6px; background:rgba(255,255,255,0.03);">



                <a href="${esc(MantisUtils.safeUrl(f.url) || '#')}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); text-decoration:none; word-break:break-all;">${esc(f.filename || 'file')}</a>



                <span style="color:var(--text-muted);"> ${esc(f.status || '')} +${esc(String(f.additions ?? 0))}/-${esc(String(f.deletions ?? 0))}</span>



            </div>`).join('');



            return `<div style="margin-top:10px;">${kv([



                ['Commit', `<a href="${esc(MantisUtils.safeUrl(c.url) || '#')}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); text-decoration:none;">${esc(c.short_sha || c.sha || '')}</a>`],



                ['Author', esc(c.author || '')],



                ['Author Email', esc(c.author_email || '')],



                ['Authored', esc(c.authored_date || '')],



                ['Committer', esc(c.committer || '')],



                ['Committed', esc(c.committed_date || '')],



                ['Verified', c.verified === true ? '<span style="color:#22c55e;">true</span>' : c.verified === false ? '<span style="color:#f59e0b;">false</span>' : ''],



                ['Verification', esc(c.verification_reason || '')],



                ['Parents', esc((c.parents || []).join(', '))]



            ])}<pre style="white-space:pre-wrap; word-break:break-word; background:rgba(0,0,0,0.28); padding:8px; border-radius:6px; font-size:0.72rem;">${esc(c.message || '')}</pre>${files ? `<div style="display:flex; flex-direction:column; gap:5px;">${files}</div>` : ''}</div>`;



        }



        if (kind === 'readme') {



            return data.content



                ? `<pre style="margin-top:10px; padding:10px; background:rgba(0,0,0,0.28); border:1px solid var(--border); border-radius:6px; white-space:pre-wrap; word-break:break-word; max-height:420px; overflow:auto;" class="dark-scroll">${esc(data.content)}</pre>`



                : renderNoData('No README content found');



        }



        if (kind === 'issues') {



            const issues = Array.isArray(data.issues) ? data.issues : [];



            if (!issues.length) return renderNoData('No GitHub issues found');



            return `<div style="margin-top:10px; display:flex; flex-direction:column; gap:8px;">${issues.map(issue => {



                const target = `gh-issue-${data.repository.replace(/[^A-Za-z0-9]/g, '-')}-${issue.number}`;



                return `<div style="border:1px solid var(--border); border-radius:6px; padding:9px; background:rgba(255,255,255,0.03);">



                    <div><a href="${esc(MantisUtils.safeUrl(issue.url) || '#')}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); text-decoration:none; font-weight:700;">#${esc(String(issue.number))} ${esc(issue.title || '')}</a></div>



                    <div style="font-size:0.7rem; color:var(--text-muted);">${esc(issue.state || '')} - ${esc(issue.author || 'unknown')} - ${esc(issue.updated_at || issue.created_at || '')} - user-generated, unverified</div>



                    ${issue.body ? `<div style="font-size:0.75rem; color:var(--text-muted); margin-top:5px; white-space:pre-wrap;">${esc(issue.body.slice(0, 500))}</div>` : ''}



                    ${renderGithubIocPivots(issue.iocs)}



                    ${issue.comments ? `<div style="margin-top:6px;">${githubActionButton('issue-comments', 'Comments', { repo: data.repository, issueNumber: issue.number, target })}</div><div id="${target}"></div>` : ''}



                </div>`;



            }).join('')}</div>`;



        }



        if (kind === 'issue-comments') {



            const comments = Array.isArray(data.comments) ? data.comments : [];



            if (!comments.length) return renderNoData('No GitHub issue comments found');



            return `<div style="margin-top:8px; display:flex; flex-direction:column; gap:6px;">${comments.map(c => `<div style="border-left:2px solid rgba(255,255,255,0.15); padding-left:8px; font-size:0.75rem;">



                <div style="color:var(--text-muted);">${esc(c.author || 'unknown')} - ${esc(c.created_at || '')}</div>



                <div style="white-space:pre-wrap;">${esc((c.body || '').slice(0, 800))}</div>



                ${renderGithubIocPivots(c.iocs)}



            </div>`).join('')}</div>`;



        }



        if (kind === 'user') {



            const user = data.user || {};



            const reposTarget = `gh-user-repos-${esc(user.login || Math.random().toString(36).slice(2))}`;



            return `<div style="margin-top:10px;">${kv([



                ['Login', `<a href="${esc(MantisUtils.safeUrl(user.url) || '#')}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); text-decoration:none;">${esc(user.login || '')}</a>`],



                ['Name', esc(user.name || '')],



                ['Bio', esc(user.bio || '')],



                ['Company', esc(user.company || '')],



                ['Location', esc(user.location || '')],



                ['Blog', MantisUtils.safeUrl(user.blog) ? `<a href="${esc(MantisUtils.safeUrl(user.blog) || '#')}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); text-decoration:none;">${esc(user.blog)}</a>` : esc(user.blog || '')],



                ['Created', esc(user.created_at || '')],



                ['Followers', esc(String(user.followers ?? ''))],



                ['Following', esc(String(user.following ?? ''))],



                ['Public Repos', esc(String(user.public_repos ?? ''))]



            ])}${user.login ? `<div style="margin-top:8px;">${githubActionButton('user-repos', 'User Repositories', { username: user.login, target: reposTarget })}</div><div id="${reposTarget}"></div>` : ''}</div>`;



        }



        if (kind === 'user-repos') {



            return renderGithubRepoList(data.repositories || []);



        }



        if (kind === 'org') {



            const org = data.organization || {};



            return `<div style="margin-top:10px;">${kv([



                ['Organization', `<a href="${esc(MantisUtils.safeUrl(org.url) || '#')}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); text-decoration:none;">${esc(org.login || '')}</a>`],



                ['Name', esc(org.name || '')],



                ['Description', esc(org.description || '')],



                ['Public Repos', esc(String(org.public_repos ?? ''))]



            ])}<div style="margin-top:8px;">${renderGithubRepoList(data.repositories || [])}</div></div>`;



        }



        return renderObjectSummary(data);



    };

























    const renderAbuseipdbBlock = (data) => {



        const block = data.normalized && data.normalized.kind === 'check_block' ? data.normalized : data;



        const addrs = Array.isArray(block.reported_addresses) ? block.reported_addresses : [];



        const net = block.network || {};



        const netLine = [net.address || block.cidr, net.netmask ? `/ ${net.netmask}` : '', net.description ? `(${net.description})` : ''].filter(Boolean).join(' ');



        let html = `<div style="display:flex; flex-direction:column; gap:10px;">



            <div style="font-size:0.72rem; font-weight:700; color:var(--text-muted); text-transform:uppercase;">CIDR Abuse Intelligence</div>



            <div style="font-size:0.8rem;"><strong style="color:var(--text-muted);">Network:</strong> <span style="font-family:var(--font-mono);">${esc(netLine || block.cidr || '')}</span></div>



            <div style="font-size:0.7rem; color:var(--text-muted);">Only reported addresses are listed - a subnet with reports is not malicious as a whole.</div>`;



        if (addrs.length === 0) {



            html += `<div class="hash-intel-empty">No reported addresses in this block for the selected window.</div>`;



        } else {



            html += `<table class="vt-table"><thead><tr><th>IP</th><th>Confidence</th><th>Reports</th><th>Last Reported</th></tr></thead><tbody>



                ${addrs.slice(0, 50).map(a => `<tr><td style="font-family:var(--font-mono);"><a href="#" class="pivot-link" data-indicator="${esc(a.ip)}" data-type="ip" style="color:var(--accent); text-decoration:none;">${esc(a.ip)}</a></td><td>${esc(String(a.score ?? ''))}</td><td>${esc(String(a.reports ?? ''))}</td><td style="font-size:0.75em;">${esc(a.last_reported || '')}</td></tr>`).join('')}



            </tbody></table>`;



            if (addrs.length > 50) html += `<div style="font-size:0.7rem; color:var(--text-muted);">...and ${addrs.length - 50} more</div>`;



        }



        html += `</div>`;



        return html;



    };







    // CyberBriefing is retired. This shows the results of saved lookups.
    const renderCyberBriefing = (data) => {



        if (!data || data.error) return renderError(data?.error || 'CyberBriefing lookup failed');



        if (Array.isArray(data) && data.length === 0) {



            return `<div class="hash-intel-empty">No CyberBriefing results found.</div>`;



        }



        const norm = data.normalized || {};



        const query = norm.query || data.query || '';







        const cbPivot = (v, type) => `<a href="#" class="pivot-link" data-indicator="${esc(v)}" data-type="${type}" style="color:var(--accent); text-decoration:none; border-bottom:1px dashed var(--accent); font-family:var(--font-mono); font-size:0.75rem; word-break:break-all;">${esc(v)}</a>`;



        const cbKw = (v, kwtype) => `<a href="#" class="pivot-keyword-link" data-kw="${esc(v)}" data-kwtype="${kwtype}" style="color:var(--accent); text-decoration:none; border-bottom:1px dashed var(--accent); font-size:0.75rem; word-break:break-all;">${esc(v)}</a>`;



        // Search entity titles look like "[IP] 203.0.113.42"; raw may carry value/type.



        const entityValue = (e) => {



            if (e.raw && typeof e.raw === 'object' && e.raw.value) return { value: String(e.raw.value), type: e.raw.type || '' };



            const m = String(e.title || '').match(/^\[([^\]]+)\]\s*(.+)$/);



            if (m) return { value: m[2].trim(), type: m[1].trim().toLowerCase() };



            return { value: String(e.title || ''), type: '' };



        };



        const sevColor = (sev) => {



            const s = String(sev || '').toLowerCase();



            if (s === 'critical') return 'var(--danger)';



            if (s === 'high') return '#f97316';



            if (s === 'medium') return 'var(--warning)';



            if (s === 'low') return 'var(--success)';



            return 'var(--text-muted)';



        };



        const nonce = Math.floor(Math.random() * 1e6);







        const iocCard = (ioc) => `



            <div style="background:rgba(0,0,0,0.2); border:1px solid rgba(255,255,255,0.06); border-radius:6px; padding:10px 12px; font-size:0.78rem; display:grid; grid-template-columns:1fr 1fr; gap:6px 12px;">



                <div style="grid-column:1/-1;"><span style="color:var(--text-muted);">IOC:</span> <span style="font-family:var(--font-mono); font-weight:600;">${esc(ioc.value || '')}</span></div>



                <div><span style="color:var(--text-muted);">Type:</span> ${esc(ioc.type || 'N/A')}</div>



                <div><span style="color:var(--text-muted);">CyberBriefing Severity:</span> <span style="font-weight:700; color:${sevColor(ioc.severity)};">${esc(ioc.severity || 'N/A')}</span></div>



                <div><span style="color:var(--text-muted);">Active:</span> ${ioc.is_active === true ? 'Yes' : (ioc.is_active === false ? 'No' : 'N/A')}</div>



                <div><span style="color:var(--text-muted);">First Seen:</span> ${esc(String(ioc.first_seen || 'N/A').slice(0, 10))}</div>



                <div><span style="color:var(--text-muted);">Last Seen:</span> ${esc(String(ioc.last_seen || 'N/A').slice(0, 10))}</div>



                ${ioc.description ? `<div style="grid-column:1/-1; color:var(--text-muted);">${esc(ioc.description)}</div>` : ''}



            </div>`;







        let html = '';



        const ioc = norm.ioc || {};



        const related = Array.isArray(norm.related_iocs) ? norm.related_iocs : [];



        if (ioc.value) {



            const label = norm.exact_match === false ? 'Related IOC Search Results' : 'Exact IOC Match';



            html += `<h4 style="margin-bottom:8px; font-size:0.9rem;">${label} (${related.length + 1})</h4>${iocCard(ioc)}`;



            if (related.length > 0) {



                html += `<ul class="hash-intel-list" style="margin-top:8px; margin-bottom:16px;">${related.slice(0, 10).map(r => `



                    <li style="padding:8px; font-size:0.78rem; border-left-color:#f59e0b;">



                        ${cbPivot(r.value, detectIocType(r.value, r.type))}



                        ${r.severity ? `<span style="margin-left:10px; font-weight:700; color:${sevColor(r.severity)};">${esc(r.severity)}</span>` : ''}



                        ${r.description ? `<div style="color:var(--text-muted); font-size:0.72rem; margin-top:2px;">${esc(r.description)}</div>` : ''}



                    </li>`).join('')}</ul>`;



            } else {



                html += `<div style="margin-bottom:16px;"></div>`;



            }



        }







        const searchResults = Array.isArray(norm.search_results) ? norm.search_results : [];



        if (searchResults.length > 0) {



            html += `<h4 style="margin-bottom:8px; font-size:0.9rem;">CyberBriefing Search Results (${searchResults.length})</h4>`;



            html += `<ul class="hash-intel-list" style="margin-bottom:16px;">${searchResults.slice(0, 25).map(e => {



                const et = String(e.entity_type || 'unknown');



                let action = '';



                if (et === 'ioc') {



                    const { value, type } = entityValue(e);



                    const pivotType = detectIocType(value, type);



                    action = pivotType === 'keyword' ? esc(value) : cbPivot(value, pivotType);



                } else if (et === 'threat_actor') {



                    action = cbKw(e.title, 'threat_actor');



                } else if (et === 'cve') {



                    const m = String(e.title || '').match(/CVE-\d{4}-\d+/i);



                    action = cbKw(m ? m[0].toUpperCase() : e.title, 'cve');



                } else {



                    action = esc(e.title || '');



                }



                return `<li style="padding:8px; font-size:0.78rem; border-left-color:#6366f1;">



                    <div><span style="font-size:0.68rem; font-weight:700; text-transform:uppercase; color:var(--text-muted);">${esc(et.replace(/_/g, ' '))}</span></div>



                    <div style="font-weight:600; margin:2px 0;">${action}</div>



                    ${e.summary ? `<div style="color:var(--text-muted); font-size:0.72rem;">${esc(e.summary)}</div>` : ''}



                    <div style="font-size:0.7rem; color:var(--text-muted); margin-top:2px;">Search Relevance: ${esc(String(Math.round((Number(e.relevance_score) || 0) * 100) / 100))}</div>



                </li>`;



            }).join('')}</ul>`;



        }







        const threats = Array.isArray(norm.threats) ? norm.threats : [];



        if (threats.length > 0) {



            html += `<h4 style="margin-bottom:8px; font-size:0.9rem;">CyberBriefing Threat Actor${threats.length > 1 ? 's' : ''} (${threats.length})</h4>`;



            html += `<div style="display:flex; flex-direction:column; gap:8px; margin-bottom:16px;">${threats.slice(0, 10).map(t => `



                <div style="background:rgba(0,0,0,0.2); border:1px solid rgba(255,255,255,0.06); border-left:3px solid #a855f7; border-radius:6px; padding:10px 12px; font-size:0.78rem; display:flex; flex-direction:column; gap:4px;">



                    <div style="font-weight:700; font-size:0.85rem;">${cbKw(t.name, 'threat_actor')}</div>



                    ${(t.aliases || []).length ? `<div><span style="color:var(--text-muted);">Aliases:</span> ${(t.aliases || []).map(a => cbKw(a, 'threat_actor')).join(' - ')}</div>` : ''}



                    ${t.origin_country ? `<div><span style="color:var(--text-muted);">Origin:</span> ${esc(t.origin_country)}</div>` : ''}



                    ${t.motivation ? `<div><span style="color:var(--text-muted);">Motivation:</span> ${esc(t.motivation)}</div>` : ''}



                    ${t.is_active !== null && t.is_active !== undefined ? `<div><span style="color:var(--text-muted);">Active:</span> ${t.is_active ? 'Yes' : 'No'}</div>` : ''}



                    ${t.first_observed ? `<div><span style="color:var(--text-muted);">First Observed:</span> ${esc(String(t.first_observed).slice(0, 10))}</div>` : ''}



                    ${t.description ? `<div style="color:var(--text-muted);">${esc(t.description)}</div>` : ''}



                </div>`).join('')}</div>`;



        }







        const cves = Array.isArray(norm.cves) ? norm.cves : [];



        if (cves.length > 0) {



            html += `<h4 style="margin-bottom:8px; font-size:0.9rem;">CyberBriefing CVE${cves.length > 1 ? 's' : ''} (${cves.length})</h4>`;



            html += `<div style="display:flex; flex-direction:column; gap:8px; margin-bottom:16px;">${cves.slice(0, 10).map(c => `



                <div style="background:rgba(0,0,0,0.2); border:1px solid rgba(255,255,255,0.06); border-left:3px solid ${sevColor(c.severity)}; border-radius:6px; padding:10px 12px; font-size:0.78rem; display:flex; flex-direction:column; gap:4px;">



                    <div style="font-weight:700; font-family:var(--font-mono);">${c.cve_id ? cbKw(c.cve_id, 'cve') : esc(c.id || 'CVE')}</div>



                    <div style="display:flex; flex-wrap:wrap; gap:12px;">



                        ${c.severity ? `<span><span style="color:var(--text-muted);">Severity:</span> <span style="font-weight:700; color:${sevColor(c.severity)};">${esc(c.severity)}</span></span>` : ''}



                        ${c.cvss_score !== null && c.cvss_score !== undefined ? `<span><span style="color:var(--text-muted);">CVSS:</span> ${esc(String(c.cvss_score))}</span>` : ''}



                        ${c.has_exploit !== null && c.has_exploit !== undefined ? `<span><span style="color:var(--text-muted);">Public Exploit:</span> ${c.has_exploit ? 'Yes' : 'No'}</span>` : ''}



                        ${c.published_at ? `<span><span style="color:var(--text-muted);">Published:</span> ${esc(String(c.published_at).slice(0, 10))}</span>` : ''}



                    </div>



                    ${c.description ? `<div style="color:var(--text-muted);">${esc(c.description)}</div>` : ''}



                </div>`).join('')}</div>`;



        }







        if (!html) return `<div class="hash-intel-empty">No CyberBriefing results found.</div>`;



        return html;



    };














    /** Shows a category and loads it once. A category that failed waits for its own button. */
    window.vtSelectRelation = (button) => {
        const explorer = button.closest('.vt-relations-explorer');
        explorer.querySelector('.vt-rel-start')?.remove();
        for (const tab of explorer.querySelectorAll('.vt-rel-pill')) {
            const selected = tab === button;
            tab.classList.toggle('active', selected);
            tab.setAttribute('aria-pressed', String(selected));
            explorer.querySelector(`#${CSS.escape(tab.dataset.target)}`).hidden = !selected;
        }
        const pane = explorer.querySelector(`#${CSS.escape(button.dataset.target)}`);
        if (!pane.childElementCount) loadVirusTotalRelation(explorer, pane, button.dataset.resultIndex);
    };

    const vtRelationStatuses = {
        findings: ['check_circle', 'Findings available'],
        empty: ['remove_circle', 'No findings'],
        error: ['warning', 'Lookup error']
    };

    function renderVtRelationStatus(status = '') {
        const [icon, label] = vtRelationStatuses[status] || [];
        return `<span class="vt-rel-status" data-status="${status}" ${icon ? `role="img" aria-label="${label}" title="${label}"` : 'hidden'}>
            ${icon ? `<span class="material-symbols-outlined" aria-hidden="true">${icon}</span>` : ''}
        </span>`;
    }

    /** Loads the relation that an analyst chose. One click is one request. */
    async function loadVirusTotalRelation(explorer, pane, resultIndex) {
        const tab = explorer?.querySelector(`[data-target="${pane.id}"]`);
        if (!tab || pane.dataset.loaded || pane.dataset.loading) return;
        const { indicator, type, rel: relation, name: relationName } = tab.dataset, run = IocSearch.runFor(explorer.closest('.result-block'));
        const vtKey = (document.getElementById('vt-key')?.value || '').trim() || localStorage.getItem('ioc_vt_key') || '';
        const results = Array.isArray(currentResults) ? currentResults[resultIndex] : currentResults;
        let status = 'error';
        pane.dataset.loading = 'true';
        pane.innerHTML = `<div class="vt-rel-loading" role="status"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Loading ${esc(relationName)}...</div>`;
        try {
            const response = await fetch(`${API_BASE}/api/vt-relation`, {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ indicator, type, relation, vt_key: vtKey })
            });
            const result = await response.json();
            if (!response.ok || result.error) throw new Error(result.error || result.detail || `HTTP ${response.status}`);
            const relations = result.data || [], hasFindings = Object.keys(relations).length > 0;
            for (const target of new Set([run?.results, results])) if (target && target.indicator === indicator && target.type === type) (target.vt_relations ||= {})[relation] = relations;
            pane.innerHTML = hasFindings ? renderVtRelationData(relation, relations) : renderNoData(`No ${relationName} relations found`);
            status = hasFindings ? 'findings' : 'empty';
            pane.dataset.loaded = 'true';
        } catch (error) {
            // Another request is sent only when the analyst presses the button.
            pane.innerHTML = `${renderError(error.message)}<button type="button" class="sigma-btn-secondary hd-small" data-ioc-act="relations">Try Again</button>`;
        }
        delete pane.dataset.loading;
        tab.querySelector('.vt-rel-status').outerHTML = renderVtRelationStatus(status);
        if (status !== 'error' && run?.historyId) window.saveHistory(run.type, run.indicator, run.results).catch(e => console.error('History save error:', e));
    }

    const renderResults = (data, index = 0, existingWrapper = null) => {



        if (!existingWrapper) ensureResultNavGroup(index, data, data?.error ? 'error' : 'success');



        const wrapper = existingWrapper || document.createElement('div');
        /** Cards of a provider with a result module of its own. False when the response has nothing to show. */
        const appendSections = (provider, sections) => {
            sections.forEach((section, order) => {
                const card = createIntelCard(section.title, section.icon, section.html);
                Object.assign(card.dataset, { order: order + 1, cardTitle: section.title.startsWith(provider) ? section.title : `${provider} ${section.title}` });
                wrapper.appendChild(card);
            });
            return sections.length > 0;
        };
        const lookupContext = { indicator: data.indicator, type: data.type || currentTab, at: renderingAt };



        if (!existingWrapper) {



            wrapper.id = `result-item-${index}`;



            wrapper.className = 'result-block';



            ensureResultEntryHeader(wrapper, data, index);



        }







        let hasData = false;









        const panel = (title, body) => body ? `
            <div style="background:rgba(255,255,255,0.03); border:1px solid var(--border); border-radius:6px; padding:12px; margin-bottom:12px; overflow-x:auto;">
                <h4 style="margin:0 0 10px 0; color:var(--accent); font-size:0.9rem;">${escapeHtml(title)}</h4>
                ${body}
            </div>
        ` : '';



        if (data.error) {



            hasData = true;



            const sourceName = data.error_source || 'Lookup Error';



            wrapper.appendChild(createIntelCard(sourceName, 'warning', renderError(data.error)));



        }







        if (data.type === 'keyword' && data.query_type && data.query_type !== 'all' && !wrapper.querySelector('.keyword-scope-note')) {



            const qtLabel = (typeof KEYWORD_TYPE_LABELS !== 'undefined' && KEYWORD_TYPE_LABELS[data.query_type]) || data.query_type;



            const queried = Array.isArray(data.sources_queried) ? data.sources_queried.filter(s => !['indicator', 'type', 'query_type'].includes(s)) : [];



            const note = document.createElement('div');



            note.className = 'keyword-scope-note';



            note.style.cssText = 'font-size:0.75rem; color:var(--text-muted); background:rgba(255,255,255,0.02); border:1px solid rgba(255,255,255,0.06); border-radius:6px; padding:8px 12px; margin-bottom:4px;';



            note.innerHTML = `<span class="material-symbols-outlined" style="margin-right:6px;" aria-hidden="true">info</span>${esc(`Specialized search: ${qtLabel}. Only providers supporting this type were queried`)}${queried.length ? esc(` (${queried.length}: ${queried.join(', ')})`) : ''}.`;



            wrapper.appendChild(note);



        }







        if (data.ransomlook) {
            hasData = true;
            if (!appendSections('RansomLook', window.IocRansomLook.sections(data.ransomlook))) wrapper.appendChild(createIntelCard('RansomLook', 'manage_search', renderNoData('No matching group, actor or victim claim')));
        }
        if (data.rwlive) {
            hasData = true;
            if (!appendSections('Ransomware.live', window.IocRansomwareLive.sections(data.rwlive))) wrapper.appendChild(createIntelCard('Ransomware.live', 'monitoring', renderNoData('No matching group or victim claim')));
        }
        if (data.orkl) {
            hasData = true;
            if (!appendSections('ORKL CTI', window.IocOrkl.sections(data.orkl))) wrapper.appendChild(createIntelCard('ORKL CTI', 'menu_book', renderNoData('No ORKL CTI results found')));
        }







        if (data.tip) {



            hasData = true;



            if (data.tip.error || !appendSections('Kaspersky TIP', window.IocKaspersky.sections(data.tip, lookupContext))) wrapper.appendChild(createIntelCard('Kaspersky TIP', 'security', data.tip.error ? renderError(readableProviderError(data.tip)) : renderNoData('Kaspersky TIP has no records')));



        }







        if (data.threatbook) {



            hasData = true;



            const book = data.threatbook;
            if (book.error || !appendSections('ThreatBook', window.IocThreatBook.sections(book, lookupContext))) {
                wrapper.appendChild(createIntelCard('ThreatBook Community', 'menu_book', book.error ? renderError(readableProviderError(book)) : renderNoData('No ThreatBook records found')));
            }



        }







        if (data.silentpush) {



            hasData = true;



            if (!appendSections('Silent Push', window.IocSilentPush.sections(data.silentpush))) wrapper.appendChild(createIntelCard('Silent Push', 'visibility_off', renderNoData('No Silent Push results found')));



        }







        if (data.driftnet) {



            hasData = true;



            if (!appendSections('Driftnet', window.IocDriftnet.sections(data.driftnet))) wrapper.appendChild(createIntelCard('Driftnet', 'lan', renderNoData('No Driftnet results found')));



        }







        if (data.pulsedive) {



            hasData = true;



            if (data.pulsedive.error || !appendSections('Pulsedive', window.IocPulsedive.sections(data.pulsedive, lookupContext))) {
                wrapper.appendChild(createIntelCard('Pulsedive Intelligence', 'waves', data.pulsedive.error ? renderError(readableProviderError(data.pulsedive)) : renderNoData(data.pulsedive.message || 'No existing Pulsedive intelligence found.')));
            }



        }







        if (data.fofa) {



            hasData = true;



            if (data.fofa.error || !appendSections('FOFA', window.IocFofa.sections(data.fofa))) wrapper.appendChild(createIntelCard('FOFA', 'travel_explore', data.fofa.error ? renderError(data.fofa.error) : renderNoData('No FOFA results found')));



        }







        if (data.validin) {



            hasData = true;



            if (!appendSections('Validin', window.IocValidin.sections(data.validin))) wrapper.appendChild(createIntelCard('Validin', 'security', renderNoData('No Validin results found')));



        }







        if (data.dnsdumpster) {



            hasData = true;



            if (!appendSections('DNSDumpster', window.IocDnsDumpster.sections(data.dnsdumpster))) wrapper.appendChild(createIntelCard('DNSDumpster', 'account_tree', renderNoData('No DNSDumpster results found')));



        }







        if (data.yara_forge) {
            hasData = true;
            if (data.yara_forge.error || !appendSections('Local Yara Rules', window.IocLocalYara.sections(data.yara_forge))) wrapper.appendChild(createIntelCard('Local Yara Rules', 'code', data.yara_forge.error ? renderError(data.yara_forge.error) : renderNoData('No rule names this value')));
        }







        if (data.malshare) {



            hasData = true;



            if (data.malshare.error || !appendSections('MalShare', window.IocMalShare.sections(data.malshare, lookupContext))) wrapper.appendChild(createIntelCard('MalShare', 'database', renderError(data.malshare.error || 'No results')));



        }







        if (data.rss_intel) {
            hasData = true;
            if (data.rss_intel.error || !appendSections('Local RSS', window.IocCtiArticles.sections('rss_intel', data.rss_intel, data.indicator))) wrapper.appendChild(createIntelCard('Local RSS', 'rss_feed', data.rss_intel.error ? renderError(data.rss_intel.error) : renderNoData('No stored article matches')));
        }







        if (data.malware_news) {



            hasData = true;



            if (data.malware_news.error || !appendSections('Malware.News', window.IocMalwareNews.sections(data.malware_news))) wrapper.appendChild(createIntelCard('Malware.News Mentions', 'newspaper', data.malware_news.error ? renderError(data.malware_news.error) : '<div class="hash-intel-empty">No Malware.News article mentions found. This does not show that the indicator is benign.</div>'));



        }







        if (data.phishstats) {
            hasData = true;
            if (!appendSections('PhishStats', window.IocPhishStats.sections(data.phishstats))) wrapper.appendChild(createIntelCard('PhishStats', 'phishing', renderNoData('No PhishStats results found')));
        }
        if (data.openphish) {
            hasData = true;
            if (!appendSections('OpenPhish', window.IocOpenPhish.sections(data.openphish))) wrapper.appendChild(createIntelCard('OpenPhish', 'phishing', renderNoData('No OpenPhish results found')));
        }

        if (data.threatminer) {



            hasData = true;



            wrapper.appendChild(createIntelCard('ThreatMiner', 'query_stats', renderThreatMiner(data.threatminer, !!data.circl?.records?.length)));



        }















        if (data.urlhaus) {



            hasData = true;



            if (!appendSections('URLhaus', window.IocUrlhaus.sections(data.urlhaus))) wrapper.appendChild(createIntelCard('URLhaus', 'link_off', renderNoData('No URLhaus results found')));



        }







        if (data.greynoise) {



            hasData = true;



            if (data.greynoise.error || !appendSections('GreyNoise', window.IocNetworkContext.greynoise(data.greynoise, lookupContext))) wrapper.appendChild(createIntelCard('GreyNoise', 'bolt', data.greynoise.error ? renderError(readableProviderError(data.greynoise)) : renderNoData('No GreyNoise records found')));



        }







        if (data.crtsh) {



            hasData = true;



            if (!appendSections('crt.sh', window.IocCrtsh.sections(data.crtsh))) wrapper.appendChild(createIntelCard('crt.sh', 'workspace_premium', renderNoData('No certificates')));



        }







        if (data.leakix || data.leakix_subdomains) {



            hasData = true;



            const merged = { ...(data.leakix || {}) };



            if (data.leakix_subdomains && (data.leakix_subdomains.subdomains || []).length && !(merged.subdomains || []).length) {



                merged.subdomains = data.leakix_subdomains.subdomains;



            }



            if (merged.error || !appendSections('LeakIX', window.IocLeakix.sections(merged, lookupContext))) wrapper.appendChild(createIntelCard('LeakIX', 'visibility', merged.error ? renderError(merged.error) : renderNoData('No LeakIX results found')));



        }







        if (data.ripe) {



            hasData = true;



            if (!appendSections('RIPEstat', window.IocRipestat.sections(data.ripe))) wrapper.appendChild(createIntelCard('RIPEstat', 'lan', renderNoData('No network data')));



        }

        const pdnsSources = [
            { label: 'ThreatMiner', recs: data.threatminer?.pdns || [] },
            { label: 'CIRCL', recs: (data.circl?.records || []).map(r => ({ domain: r.rrname, ip: r.rdata, record_type: r.rrtype, first_seen: r.first_seen, last_seen: r.last_seen, observation_count: r.count })) }
        ];
        if (pdnsSources[1].recs.length) {
            hasData = true;
            wrapper.appendChild(createIntelCard('Passive DNS', 'sync', renderPdnsMerged(pdnsSources)));
        } else if (data.circl?.error) {
            wrapper.appendChild(createIntelCard('CIRCL Passive DNS', 'sync', renderError(readableProviderError(data.circl))));
            hasData = true;
        }

        const infraSources = [
            { label: 'BinaryEdge', list: data.binaryedge?.observations || [] }
        ];
        if (infraSources[0].list.length) {
            hasData = true;
            wrapper.appendChild(createIntelCard('Infrastructure', 'dns', renderInfraMerged(infraSources)));
        }

        if (data.netlas) {
            hasData = true;
            if (data.netlas.error || !appendSections('Netlas', window.IocNetlas.sections(data.netlas))) wrapper.appendChild(createIntelCard('Netlas', 'language', data.netlas.error ? renderError(data.netlas.error) : renderNoData('No Netlas results found')));
        }
        if (data.zoomeye) {
            hasData = true;
            if (data.zoomeye.error || !appendSections('ZoomEye', window.IocZoomEye.sections(data.zoomeye))) wrapper.appendChild(createIntelCard('ZoomEye', 'visibility', data.zoomeye.error ? renderError(data.zoomeye.error) : renderNoData('No ZoomEye results found')));
        }

        if (data.commoncrawl) {



            hasData = true;



            if (!appendSections('Common Crawl', window.IocCommonCrawl.sections(data.commoncrawl))) wrapper.appendChild(createIntelCard('Common Crawl', 'inventory_2', renderNoData('No Common Crawl results found')));



        }











        if (data.sans) {



            hasData = true;



            if (data.sans.error || !appendSections('SANS ISC', window.IocNetworkContext.sans(data.sans, lookupContext))) wrapper.appendChild(createIntelCard('SANS ISC', 'security', data.sans.error ? renderError(readableProviderError(data.sans)) : renderNoData('No SANS ISC records found')));



        }















        if (data.cti_articles) {
            hasData = true;
            if (data.cti_articles.error || !appendSections('CTI Articles', window.IocCtiArticles.sections('cti_articles', data.cti_articles, data.indicator))) wrapper.appendChild(createIntelCard('CTI Articles', 'article', data.cti_articles.error ? renderError(data.cti_articles.error) : renderNoData('No collected article matches')));
        }







        if (data.cti_mentions) {
            hasData = true;
            if (data.cti_mentions.error || !appendSections('CTI Articles', window.IocCtiArticles.sections('cti_mentions', data.cti_mentions, data.indicator))) wrapper.appendChild(createIntelCard('CTI Articles', 'article', data.cti_mentions.error ? renderError(data.cti_mentions.error) : renderNoData('No collected article names this indicator')));
        }







        if (data.threat_actor_knowledge) {
            hasData = true;
            if (data.threat_actor_knowledge.error || !appendSections('Threat Actor', window.IocGalaxyKb.sections('threat_actor_knowledge', data.threat_actor_knowledge))) wrapper.appendChild(createIntelCard('Threat Actor', 'groups', data.threat_actor_knowledge.error ? renderError(data.threat_actor_knowledge.error) : renderNoData('No actor profile matches')));
        }







        if (data.malware_tools_knowledge) {
            hasData = true;
            if (data.malware_tools_knowledge.error || !appendSections('Malware & Tools', window.IocGalaxyKb.sections('malware_tools_knowledge', data.malware_tools_knowledge))) wrapper.appendChild(createIntelCard('Malware & Tools', 'build', data.malware_tools_knowledge.error ? renderError(data.malware_tools_knowledge.error) : renderNoData('No malware or tool profile matches')));
        }







        if (data.ransom_yara_explorer) {
            hasData = true;
            if (!appendSections('Ransomware Monitor YARA', window.IocRansomwareLive.legacyRules(data.ransom_yara_explorer))) wrapper.appendChild(createIntelCard('Ransomware Monitor YARA', 'code', renderNoData('No matching rule references')));
        }







        if (data.vulnerability_intel) {
            hasData = true;
            if (data.vulnerability_intel.error || !appendSections('Vulnerability Intelligence', window.IocVulnerabilityIntel.sections(data.vulnerability_intel))) wrapper.appendChild(createIntelCard('Vulnerability Intelligence', 'bug_report', data.vulnerability_intel.error ? renderError(data.vulnerability_intel.error) : renderNoData('No vulnerability matches')));
        }







        if (data.x_monitor) {
            hasData = true;
            if (data.x_monitor.error || !appendSections('X Monitor', window.IocXMonitor.sections(data.x_monitor))) wrapper.appendChild(createIntelCard('X Monitor', 'forum', data.x_monitor.error ? renderError(data.x_monitor.error) : renderNoData('No stored post matches')));
        }







        if (data.github) {



            hasData = true;



            wrapper.appendChild(createIntelCard('GitHub Code Search', 'code', renderGithub(data.github)));



        }







        if (data.github_repos) {



            hasData = true;



            wrapper.appendChild(createIntelCard('GitHub Threat Intel Repos', 'code', renderGithubRepos(data.github_repos)));



        }







        if (data.archive) {



            hasData = true;



            if (!appendSections('Internet Archive', window.IocInternetArchive.sections(data.archive))) wrapper.appendChild(createIntelCard('Internet Archive', 'account_balance', renderNoData('No Internet Archive results found')));



        }







        if (data.twitter) {
            hasData = true;
            if (!appendSections('Twitter/X', window.IocTwitter.sections(data.twitter))) wrapper.appendChild(createIntelCard('Twitter/X', 'forum', renderNoData('No matching posts')));
        }







        if (data.offensive_ai_intel) {
            hasData = true;
            if (data.offensive_ai_intel.error || !appendSections('AOF Intelligence', window.IocAof.sections(data.offensive_ai_intel))) wrapper.appendChild(createIntelCard('AOF Intelligence', 'smart_toy', data.offensive_ai_intel.error ? renderError(data.offensive_ai_intel.error) : renderNoData('No published record matches')));
        }

        if (data.reputation_feeds) {
            hasData = true;
            const feeds = data.reputation_feeds;
            if (feeds.error || !appendSections('Reputation Feeds', window.IocFeeds.sections(feeds, lookupContext))) {
                wrapper.appendChild(createIntelCard('Reputation Feeds', 'sensors', feeds.error ? renderError(feeds.error) : renderNoData('No feed matches found')));
            }
        }

        if (data.c2_exposure) {
            hasData = true;
            if (data.c2_exposure.error || !appendSections('C2 & Attack Tool Exposure', window.IocC2Exposure.sections(data.c2_exposure))) wrapper.appendChild(createIntelCard('C2 & Attack Tool Exposure', 'cell_tower', data.c2_exposure.error ? renderError(data.c2_exposure.error) : renderNoData('No saved observation matches')));
        }

        if (data.urlscan) {



            hasData = true;



            if (!appendSections('URLScan.io', window.IocUrlscan.sections(data.urlscan))) wrapper.appendChild(createIntelCard('URLScan.io', 'query_stats', renderNoData('No URLScan.io results found')));



        }







        // Sources that delivered a file. Nothing is requested before a click, also in saved lookups.
        if ((data.type || currentTab) === 'hash' && data.hash_algorithm === 'sha256' && window.MantisApiKeysUI.keyState('urlscan').usable && !wrapper.querySelector('[data-obs-slot^="urlscan|file|"]')) {
            hasData = true;
            wrapper.appendChild(createIntelCard('URLScan Download Sources', 'query_stats', window.IocUrlscan.fileSources(data.indicator)));
        }







        if (data.shodan) {



            hasData = true;



            if (data.shodan.error || !appendSections('Shodan', window.IocShodan.sections(data.shodan))) wrapper.appendChild(createIntelCard('Shodan', 'language', data.shodan.error ? renderError(data.shodan.error) : renderNoData('No Shodan results found')));



        }







        if (data.threatcluster) {
            hasData = true;
            if (!appendSections('ThreatCluster', window.IocThreatCluster.sections(data.threatcluster))) wrapper.appendChild(createIntelCard('ThreatCluster', 'hub', renderNoData('No matching clusters')));
        }

        if (data.netapi) {
            hasData = true;
            if (!appendSections('NetAPI', window.IocNetApi.sections(data.netapi))) wrapper.appendChild(createIntelCard('NetAPI', 'radar', renderNoData('Not listed')));
        }

        if (data.abuseipdb) {



            hasData = true;



            const abuse = data.abuseipdb, block = abuse.normalized?.kind === 'check_block' || abuse.reported_addresses || abuse.networkAddress || abuse.cidr;
            if (block || abuse.error || !appendSections('AbuseIPDB', window.IocAbuseIpdb.sections(abuse, lookupContext))) {
                wrapper.appendChild(createIntelCard('AbuseIPDB', 'groups', abuse.error ? renderError(readableProviderError(abuse)) : block ? renderAbuseipdbBlock(abuse) : renderNoData('No AbuseIPDB records found')));
            }



        }







        if (data.censys) {



            hasData = true;



            if (!appendSections('Censys', window.IocCensys.sections(data.censys))) wrapper.appendChild(createIntelCard('Censys', 'travel_explore', renderNoData('No Censys results found')));



        }







        for (const id of window.IocEnterprise.IDS) {
            if (!data[id]) continue;
            hasData = true;
            const name = window.IocEnterprise.NAMES[id];
            if (!appendSections(name, window.IocEnterprise.sections(id, data[id], lookupContext))) wrapper.appendChild(createIntelCard(name, 'shield', renderNoData(`${name} returned no readable record`)));
        }

        if (data.etugen) {



            hasData = true;



            if (!appendSections('Etugen', window.IocEtugen.sections(data.etugen))) wrapper.appendChild(createIntelCard('Etugen', 'track_changes', renderNoData('No Etugen results found')));



        }







        if (data['hybrid-analysis']) {



            hasData = true;



            const ha = data['hybrid-analysis'];
            // Answers without a record from earlier versions are not reliable: those versions could not read the current format.
            const unread = !ha.error && !ha.lookup_status && !ha.collected_at ? 'This answer was saved by an earlier version that could not read Hybrid Analysis results. Run the lookup again.' : '';
            if (ha.error || !appendSections('Hybrid Analysis', window.IocSandbox.sections('hybrid-analysis', ha, lookupContext))) wrapper.appendChild(createIntelCard('Hybrid Analysis', 'memory', ha.error || unread ? renderError(ha.error || unread) : renderNoData('No Hybrid Analysis report found')));



        }







        if (data.virustotal) {



            hasData = true;



            const resultType = data.type || currentTab;



            if (resultType === 'hash' && data.virustotal.data?.attributes) {
                window.IocVirusTotal.fileSections(data.virustotal, data).forEach((section, order) => {
                    const card = createIntelCard(section.title, section.icon, section.html);
                    Object.assign(card.dataset, { order: order + 1, cardTitle: `VirusTotal ${section.title}` });
                    wrapper.appendChild(card);
                });
            } else {
                const verdict = createIntelCard('VirusTotal Detection', 'bug_report', renderVtDetections(data.virustotal, resultType));
                verdict.dataset.order = 1;
                wrapper.appendChild(verdict);
                window.IocVirusTotal.networkSections(data.virustotal, resultType).forEach(section => {
                    const card = createIntelCard(section.title, section.icon, section.html);
                    Object.assign(card.dataset, { order: section.order, cardTitle: `VirusTotal ${section.title}` });
                    wrapper.appendChild(card);
                });
            }
            window.IocEnterprise.gti(data.virustotal, resultType).forEach(section => {
                const card = createIntelCard(section.title, section.icon, section.html);
                Object.assign(card.dataset, { order: 2, cardTitle: section.title });
                wrapper.appendChild(card);
            });
            const ind = data.indicator;



            let rels = [];







            if (resultType === 'domain' || resultType === 'ip') {



                rels = [



                    { name: 'Communicating Files', id: 'communicating_files', icon: 'ios_share' },



                    { name: 'Downloaded Files', id: 'downloaded_files', icon: 'download' },



                    { name: 'Referrer Files', id: 'referrer_files', icon: 'upload_file' },



                    { name: 'URLs', id: 'urls', icon: 'link' },



                    { name: 'DNS Resolutions', id: 'resolutions', icon: 'lan' },



                    { name: 'Threat Actors', id: 'related_threat_actors', icon: 'groups' },



                    { name: 'References', id: 'related_references', icon: 'newspaper' }



                ];



                if (resultType === 'domain') {



                    rels.push({ name: 'Subdomains', id: 'subdomains', icon: 'account_tree' });



                    rels.push({ name: 'Siblings', id: 'siblings', icon: 'account_tree' });



                } else if (resultType === 'ip') {



                    rels.push({ name: 'Collections', id: 'collections', icon: 'layers' });



                    rels.push({ name: 'Graphs', id: 'graphs', icon: 'schema' });



                }



                rels.push({ name: 'Historical SSL', id: 'historical_ssl_certificates', icon: 'workspace_premium' });



                rels.push({ name: 'Historical Whois', id: 'historical_whois', icon: 'badge' });



            } else if (resultType === 'url') {



                rels = [



                    { name: 'Communicating Files', id: 'communicating_files', icon: 'ios_share' },



                    { name: 'Downloaded Files', id: 'downloaded_files', icon: 'download' },



                    { name: 'Referrer Files', id: 'referrer_files', icon: 'upload_file' },



                    { name: 'Redirecting URLs', id: 'redirecting_urls', icon: 'alt_route' },



                    { name: 'Redirects To', id: 'redirects_to', icon: 'arrow_forward' },



                    { name: 'Threat Actors', id: 'related_threat_actors', icon: 'groups' },



                    { name: 'References', id: 'related_references', icon: 'newspaper' }



                ];



            }







            if (rels.length > 0) {
                const openRel = rels.findIndex(rel => data.vt_relations?.[rel.id]); // -1: nothing is loaded yet
                const explorerCardHtml = `
                    <div class="vt-relations-explorer">
                        <div class="vt-section-header" style="border:none; padding-bottom:0;">
                            <h4 class="vt-section-title"><span class="material-symbols-outlined" aria-hidden="true">lan</span> VirusTotal Relations Explorer</h4>
                            <span style="font-size:0.72rem; color:var(--text-muted);">${rels.length} Relation Categories Available</span>
                        </div>
                        <div class="vt-relations-layout">
                        <div class="vt-relations-nav dark-scroll" role="group" aria-label="VirusTotal relation categories">
                            ${rels.map((rel, rIdx) => `
                                <button type="button" 
                                    class="vt-rel-pill ${rIdx === openRel ? 'active' : ''}" aria-pressed="${rIdx === openRel}" aria-controls="vt-rel-${index}-${rel.id}"
                                    data-rel="${esc(rel.id)}" 
                                    data-name="${esc(rel.name)}" 
                                    data-target="vt-rel-${index}-${rel.id}" 
                                    data-indicator="${esc(ind)}" 
                                    data-type="${esc(resultType)}" 
                                    data-result-index="${index}" 
                                    onclick="vtSelectRelation(this)">
                                    <span class="material-symbols-outlined" aria-hidden="true">${rel.icon}</span> ${esc(rel.name)}
                                    ${renderVtRelationStatus(data.vt_relations?.[rel.id]
                                        ? (Object.keys(data.vt_relations[rel.id]).length ? 'findings' : 'empty')
                                        : '')}
                                </button>
                            `).join('')}
                        </div>
                        <div class="vt-rel-view-pane">
                            ${openRel < 0 ? '<p class="vt-rel-loading vt-rel-start">Select a category to load its records. Each new category uses one VirusTotal request.</p>' : ''}
                            ${rels.map((rel, i) => {
                                const saved = data.vt_relations?.[rel.id];
                                return `<div id="vt-rel-${index}-${rel.id}" class="vt-rel-pane"
                                    ${i === openRel ? '' : 'hidden'} ${saved ? 'data-loaded="true"' : ''}>
                                    ${saved ? (Object.keys(saved).length ? renderVtRelationData(rel.id, saved) : renderNoData(`No ${rel.name} relations found`))
                                        : ''}
                                </div>`;
                            }).join('')}
                        </div>
                        </div>
                    </div>
                `;

                const relCard = createIntelCard('VirusTotal Relations', 'schema', explorerCardHtml);
                relCard.dataset.order = 8;
                relCard.id = `card-vt-rel-explorer-${index}`;
                wrapper.appendChild(relCard);

            }
        }

        // MalwareBazaar



        if (data.malwarebazaar) {



            hasData = true;



            if (data.malwarebazaar.error || !appendSections('MalwareBazaar', window.IocMalwareBazaar.sections(data.malwarebazaar, lookupContext))) wrapper.appendChild(createIntelCard('MalwareBazaar', 'pest_control', data.malwarebazaar.error ? renderError(readableProviderError(data.malwarebazaar)) : renderNoData('No MalwareBazaar records found')));



        }







        // YARAify



        if (data.yaraify) {



            hasData = true;



            if (data.yaraify.error || !appendSections('YARAify', window.IocYaraify.sections(data.yaraify, lookupContext))) wrapper.appendChild(createIntelCard('YARAify', 'biotech', data.yaraify.error ? renderError(readableProviderError(data.yaraify)) : renderNoData('No YARAify record')));



        }







        // ThreatFox




        if (data.threatfox) {



            hasData = true;



            const tf = data.threatfox, sections = tf.error ? [] : window.IocThreatFox.sections(tf, { indicator: data.indicator, type: data.type || currentTab, at: renderingAt });
            sections.forEach((section, order) => {
                const card = createIntelCard(section.title, section.icon, section.html);
                Object.assign(card.dataset, { order: order + 1, cardTitle: `ThreatFox ${section.title}` });
                wrapper.appendChild(card);
            });
            if (!sections.length) {
                // Keyword summaries saved by earlier versions are a single object without an indicator.
                const summary = tf.data && typeof tf.data === 'object' && !Array.isArray(tf.data) && Object.keys(tf.data).length;
                wrapper.appendChild(createIntelCard('ThreatFox IOC Data', 'bug_report', tf.error ? renderError(readableProviderError(tf)) : summary ? renderThreatFoxKeywordInfo(tf.data) : renderNoData('No ThreatFox records found')));
            }



        }







        // TweetFeed



        if (data.tweetfeed) {
            hasData = true;
            if (!appendSections('TweetFeed', window.IocTweetFeed.sections(data.tweetfeed))) wrapper.appendChild(createIntelCard('TweetFeed', 'rss_feed', renderNoData('No matching records')));
        }







        // CyberBriefing



        if (data.cb) {



            hasData = true;



            wrapper.appendChild(createIntelCard('CyberBriefing', 'work', renderCyberBriefing(data.cb)));



        }







        // AlienVault OTX



        if (data.alienvault) {



            hasData = true;



            const otx = data.alienvault;
            if (otx.error || !appendSections('AlienVault OTX', window.IocOtx.sections(otx, lookupContext))) {
                wrapper.appendChild(createIntelCard('AlienVault OTX', 'sensors', otx.error ? renderError(readableProviderError(otx)) : renderNoData('No OTX records found')));
            }



        }







        // Triage



        if (data.triage) {



            hasData = true;






            if (data.triage.error || !appendSections('Triage Sandbox', window.IocSandbox.sections('triage', data.triage, lookupContext))) wrapper.appendChild(createIntelCard('Triage Sandbox', 'code', data.triage.error ? renderError(data.triage.error) : renderNoData('No Triage analysis found')));



        }

if (data.threatactorusernames) {
            hasData = true;
            if (!appendSections('ThreatActorUsernames', window.IocThreatActorUsernames.sections(data.threatactorusernames, data.indicator))) wrapper.appendChild(createIntelCard('ThreatActorUsernames', 'person_search', renderNoData('No matching username records')));
        }
        if (data.misp) {



            hasData = true;



            if (!appendSections('MISP Intelligence', window.IocMisp.sections(data.misp))) wrapper.appendChild(createIntelCard('MISP Intelligence', 'schema', renderNoData('No matching attributes')));



        }







        if (data.misp_galaxy) {
            hasData = true;
            if (data.misp_galaxy.error || !appendSections('MISP Galaxy', window.IocGalaxyKb.sections('misp_galaxy', data.misp_galaxy))) wrapper.appendChild(createIntelCard('MISP Galaxy', 'hub', data.misp_galaxy.error ? renderError(data.misp_galaxy.error) : renderNoData('No cluster matches')));
        }















        if (!existingWrapper && !hasData && !data.error && data.type !== 'keyword') {



            wrapper.innerHTML += `



                <div class="empty-state">



                    <span class="material-symbols-outlined" aria-hidden="true">visibility_off</span>



                    <p>No results found for this indicator across any configured provider.</p>



                </div>



            `;



        }







        if (!existingWrapper) resultsContainer.appendChild(wrapper);



        sortResultCards(wrapper);



        rebuildResultSubNav(index, wrapper);



        if (!existingWrapper) updateResultEntryStatus(index, wrapper);













        return hasData;



    };



    // ---- IOC lookups ----
    // Browsers open six connections per host. One stays free, so that the page keeps responding.
    const IOC_PARALLEL = 5;
    const IOC_TIMEOUT_MS = 120000;
    // threat_assessment, threat_assessment_summary and i2a are in lookups saved by earlier versions. They are kept there but not shown.
    const LEGACY_FIELDS = ['threat_assessment', 'threat_assessment_summary', 'threat_assessment_ai_model', 'i2a'];
    const LOOKUP_FIELDS = new Set(['indicator', 'type', 'query_type', 'hash_algorithm', 'ip_version', 'ip_scope', 'infra_query_type',
        'sources_queried', 'not_queried', 'duration_ms', 'error', 'error_source', 'ai_notes', 'vt_relations', ...LEGACY_FIELDS]);
    let activeIocRun = null;

    /** Read for every lookup and retry, so that a key added in the meantime is used. */
    const iocKeyPayload = () => {
        const payload = {};
        ['vt', 'threatbook', 'silentpush', 'driftnet', 'urlscan', 'ha', 'shodan', 'censys', 'netlas', 'etugen', 'fofa', 'zoomeye', 'validin', 'pulsedive', 'dnsdumpster',
            'github', 'abuseipdb', 'threatcluster', 'netapi', 'greynoise', 'leakix', 'phishstats', 'misp'].forEach(name => { payload[`${name}_key`] = localStorage.getItem(`ioc_${name}_key`) || ''; });
        ['abusech', 'malshare', 'triage', 'tip', 'rwlive', 'ransomlook'].forEach(name => {
            const input = document.getElementById(`${name}-key`);
            payload[`${name}_key`] = input ? input.value.trim() : localStorage.getItem(`ioc_${name}_key`) || '';
        });
        payload.otx_key = readOtxKey();
        payload.misp_url = localStorage.getItem('ioc_misp_url') || '';
        payload.misp_verify_ssl = localStorage.getItem('ioc_misp_verify_ssl') !== 'false';
        payload.github_repos = (localStorage.getItem('ioc_github_repos') || 'mthcht/ThreatHunting-Keywords\nmthcht/ThreatIntel-Reports\nalexander-hanel/APTnotes-md\nblackorbird/APT_REPORT\nThreatLabz/ransomware_notes')
            .split('\n').map(x => x.trim()).filter(Boolean);
        return payload;
    };

    const createResultWrapper = (index, data, restored = false) => {
        const wrapper = document.createElement('div');
        wrapper.id = `result-item-${index}`;
        wrapper.className = `result-block${index ? '' : ' active'}`;
        wrapper.dataset.iocIndicator = data.indicator;
        wrapper.dataset.iocType = data.type;
        if (restored) wrapper.dataset.restored = 'true';
        resultsContainer.appendChild(wrapper);
        ensureResultEntryHeader(wrapper, data, index);
        return wrapper;
    };

    /** Shows a source that has no records to show: queued, loading, empty or failed. */
    const showSourceState = (run, id) => {
        const { status, message, label } = run.sources.get(id);
        getResultCards(run.wrapper).filter(card => card.dataset.sourceId === id).forEach(card => card.remove());
        const card = document.createElement('div');
        card.className = 'intel-card ioc-state-card';
        Object.assign(card.dataset, { sourceId: id, providerStatus: status, providerMessage: message || '' });
        const ready = !['pending', 'loading'].includes(status);
        const extra = !ready ? '' : id === 'reputation_feeds' ? window.IocFeeds.stateExtra(run.results.reputation_feeds, run.sources.get(id).at) : id === 'openphish' ? window.IocOpenPhish.stateExtra(run.results.openphish) : id === 'netapi' ? window.IocNetApi.stateExtra(run.results.netapi) : id === 'threatcluster' ? window.IocThreatCluster.stateExtra(run.results.threatcluster) : id === 'yaraify' ? window.IocYaraify.stateExtra(run.results.yaraify) : ['github', 'github_repos'].includes(id) ? window.IocGithub.stateExtra(run.results[id], id) : window.IocLocal.stateExtra(id, run.results);
        card.innerHTML = `<h3>${esc(label)}</h3>${IocSearch.stateBody(status, message, label)}${extra}`;
        ensureResultEvidenceStack(run.wrapper).appendChild(card);
    };

    /** Shows one provider response and records its state. */
    const showSourceResult = (run, id, data, info = {}) => {
        const parts = Object.entries(data).filter(([key, value]) => !LOOKUP_FIELDS.has(key) && value !== undefined);
        const verdicts = parts.map(([, value]) => IocSearch.classifyResponse(value));
        let verdict = info.verdict || null;
        if (!verdict && !parts.length) verdict = data.error ? IocSearch.classifyResponse({ error: data.error }) : { status: 'empty', message: '' };
        if (!verdict && verdicts.every(Boolean)) verdict = verdicts.find(v => v.status !== 'empty') || verdicts[0];
        const cached = parts.some(([, value]) => value?.cached === true);
        const record = (status, message) => IocSearch.setStatus(run, id, status, message, { at: Object.hasOwn(info, 'at') ? info.at : Date.now(), ms: info.ms ?? null, cached });
        if (verdict) {
            record(verdict.status, verdict.message);
            showSourceState(run, id);
            return;
        }
        getResultCards(run.wrapper).filter(card => card.dataset.sourceId === id).forEach(card => card.remove());
        renderingSource = id;
        renderingAt = info.at ?? Date.now();
        try {
            const { indicator, type, query_type, hash_algorithm, vt_relations } = run.results;
            renderResults({ ...data, error: undefined, indicator, type, query_type, hash_algorithm, ...(id === 'virustotal' ? { vt_relations } : {}) }, run.index, run.wrapper);
        } catch (error) {
            console.error(`Result of ${id} could not be displayed:`, error);
            record('error', `The response was received but could not be displayed: ${error.message}`);
            showSourceState(run, id);
            return;
        } finally {
            renderingSource = '';
        }
        const states = getResultCards(run.wrapper).filter(card => card.dataset.sourceId === id).map(resultCardState);
        const best = RESULT_STATE_ORDER.map(name => states.find(s => s.status === name)).find(Boolean) || { status: 'empty', message: '' };
        record(best.status === 'loading' ? 'results' : best.status, best.message);
        if (!states.length) showSourceState(run, id);
    };

    const refreshLookup = run => {
        sortResultCards(run.wrapper);
        rebuildResultSubNav(run.index, run.wrapper);
    };

    /** Draws the cards of one source again after an analyst loaded more of its data. */
    IocSearch.redraw = (run, id) => {
        const { at, ms } = run.sources.get(id);
        showSourceResult(run, id, { [id]: run.results[id] }, { at, ms });
        refreshLookup(run);
    };

    const querySource = async (run, id, signal) => {
        const startedAt = Date.now(), request = new AbortController();
        const stop = () => request.abort();
        signal.addEventListener('abort', stop, { once: true });
        const timer = setTimeout(stop, IOC_TIMEOUT_MS);
        IocSearch.setStatus(run, id, 'loading', '', { sent: true });
        showSourceState(run, id);
        refreshLookup(run);
        const payload = { ...iocKeyPayload(), indicator: run.indicator, type: run.type, sources: [id] };
        if (run.type === 'keyword') {
            Object.assign(payload, { keyword: run.indicator, query_type: run.queryType });
            if (id === 'misp_galaxy') payload.selected_sources = [...run.sources.keys()];
        }
        let data = null, verdict = null;
        try {
            const enterprise = window.IocEnterprise.IDS.includes(id); // these sources get only the indicator, never the other keys
            const response = await fetch(`${API_BASE}${enterprise ? `/api/enterprise/${id}/lookup` : `/api/query/${run.type}`}`, {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(enterprise ? { type: run.type, indicator: run.indicator } : payload), signal: request.signal
            });
            if (!response.ok) {
                const detail = (await response.json().catch(() => ({}))).detail;
                const message = typeof detail === 'string' ? detail : `MANTIS answered with HTTP ${response.status}`;
                verdict = { status: response.status === 429 ? 'rate' : response.status === 504 ? 'timeout' : 'error', message };
            } else data = await response.json();
        } catch (error) {
            if (signal.aborted) return;
            verdict = request.signal.aborted ? { status: 'timeout', message: `No answer after ${IOC_TIMEOUT_MS / 1000} seconds` } : { status: 'error', message: error.message };
        } finally {
            clearTimeout(timer);
            signal.removeEventListener('abort', stop);
            window.MantisApiKeysUI?.statusChanged(); // the provider may have accepted or refused the key
        }
        if (signal.aborted) return; // cancelled, or replaced by another lookup
        const parts = {};
        for (const [key, value] of Object.entries(data || {})) {
            if (!LOOKUP_FIELDS.has(key)) parts[key] = value;
            else if (['hash_algorithm', 'query_type', 'ip_version', 'ip_scope', 'infra_query_type'].includes(key)) run.results[key] = value;
        }
        if (verdict) run.results[id] = { error: verdict.message, error_source: id };
        else Object.assign(run.results, parts);
        const skipped = data?.not_queried?.find(item => item.source === id);
        if (skipped && !Object.keys(parts).length) verdict = { status: skipped.reason === 'api_key_required' ? 'key' : 'skipped', message: '' };
        showSourceResult(run, id, { ...parts, error: data?.error }, { verdict, ms: Date.now() - startedAt });
        if (run.results.hash_algorithm) ensureResultEntryHeader(run.wrapper, run.results, run.index);
        refreshLookup(run);
        if (window.mantisAI?.syncCase) window.mantisAI.syncCase('lookup result updated').catch(err => console.debug('MANTIS AI case sync skipped:', err));
    };

    /** Queries the given sources; used for a new lookup and for a retry. */
    const collectSources = async (run, ids) => {
        const { wrapper } = run, controller = run.controller = new AbortController(), startedAt = Date.now();
        activeIocRun = run;
        run.state = 'running';
        // A retry of saved results becomes a new history entry. The saved one stays as it was.
        if (run.restoredAt) Object.assign(run, { restoredAt: null, historyId: null, legacy: false, startedAt });
        run.fresh = true;
        wrapper.dataset.sourcesComplete = 'false';
        ids.forEach(id => {
            delete run.results[id];
            IocSearch.setStatus(run, id, 'pending', '', { label: sourceLabel(id), sent: false, at: null, ms: null, cached: false });
            showSourceState(run, id);
        });
        refreshLookup(run);
        const queue = [...ids];
        await Promise.all(Array.from({ length: Math.min(IOC_PARALLEL, ids.length) }, async () => {
            while (queue.length && !controller.signal.aborted) await querySource(run, queue.shift(), controller.signal);
        }));
        if (controller.signal.aborted) return;
        run.state = 'complete';
        run.results.sources_queried = [...run.sources.values()].filter(s => !['key', 'skipped', 'cancelled'].includes(s.status)).map(s => s.id);
        run.results.duration_ms = Date.now() - startedAt;
        // An assessment saved by an earlier version does not describe the new results.
        LEGACY_FIELDS.forEach(name => { delete run.results[name]; });
        finishLookup(run);
        window.saveHistory(run.type, run.indicator, run.results).catch(e => console.error('History save error:', e));
    };

    const finishLookup = run => {
        const answered = IocSearch.counts(run).answered > 0;
        run.wrapper.dataset.sourcesComplete = 'true';
        if (run.wrapper.isConnected) saveBtn.style.display = answered ? 'inline-flex' : 'none';
        refreshLookup(run);
    };

    function cancelIocRun(run) {
        if (run?.state !== 'running') return;
        run.state = 'cancelled';
        run.controller.abort();
        for (const source of [...run.sources.values()]) {
            if (!['pending', 'loading'].includes(source.status)) continue;
            IocSearch.setStatus(run, source.id, 'cancelled');
            showSourceState(run, source.id);
        }
        finishLookup(run);
        if (IocSearch.counts(run).answered) window.saveHistory(run.type, run.indicator, run.results).catch(e => console.error('History save error:', e));
    }

    const performSearch = async (keywordType = 'all') => {
        if (document.body.classList.contains('infra-hunt-mode')) {
            if (typeof window.runInfraHuntPreview === 'function') {
                window.runInfraHuntPreview();
                return;
            }
        }
        const indicator = inputField.value.trim();
        if (!indicator) return;

        // Defanged input is refanged, e.g. hxxp://evil[.]com.
        const classified = classifyIocInput(indicator);
        const type = activeIocTab === 'auto' && currentTab !== 'infra' ? classified.type || 'keyword' : currentTab === 'auto' ? classified.type || 'keyword' : currentTab;
        const value = classified.type === type ? classified.value : refangIocInput(indicator);
        const request = type === 'domain' ? normalizeDomainInput(value) : type === 'ip' ? normalizeIpInput(value) : type === 'url' ? normalizeUrlInput(value) : type === 'hash' ? value : indicator;
        const queryType = type === 'keyword' && currentTab === 'keyword' ? keywordType : 'all';
        const eligible = getSelectedSources(type);
        const key = JSON.stringify([type, request, queryType, eligible]);
        if (activeIocRun?.state === 'running' && activeIocRun.key === key && activeIocRun.wrapper.isConnected) {
            showNotification('This lookup is already running.');
            return;
        }
        cancelIocRun(activeIocRun);
        activeKeywordType = keywordType;
        const picker = document.querySelector('.ioc-source-picker');
        picker.open = false; // the results get the space
        currentResults = null;
        detachResultsNavigationObserver();
        activeSourceTabs.clear();
        resultsContainer.innerHTML = '';
        saveBtn.style.display = 'none';

        const valid = { hash: /^[a-f0-9]+$/i.test(request) && [32, 40, 64, 96, 128].includes(request.length), ip: isIpv4Literal(request) || isIpv6Literal(request),
            domain: /^[^\s/]+\.[^\s/]+$/.test(request), url: /^https?:\/\/[^\s/]/i.test(request) }[type] ?? true;
        if (!valid || !eligible.length) {
            renderLookupErrorResult(request, valid ? `No selected source supports ${IocSearch.typeLabel(type)} lookups. Select one under Sources.`
                : `This is not a valid ${IocSearch.typeLabel(type)}. Check the value, or let MANTIS detect the type.`, 0, type);
            if (valid) picker.open = true;
            return;
        }

        const results = { indicator: request, type, ...(type === 'keyword' ? { query_type: queryType } : {}) };
        const wrapper = createResultWrapper(0, results);
        const run = IocSearch.createRun({ key, index: 0, wrapper, indicator: request, type, queryType, results, selected: getSelectedSources().length, eligible: eligible.length });
        IocSearch.attach(run, wrapper);
        currentResults = results; // the same object is filled while the sources answer
        scrollObserver.observe(wrapper);
        window.tiCases?.lookupAndRender(wrapper, request, type).catch(error => console.warn('Internal TI lookup failed:', error));
        await collectSources(run, eligible);
    };

    /** Shows a saved lookup without asking any provider. */
    function restoreIocLookup(data, index, item, fallbackType) {
        const type = data.type || fallbackType, indicator = data.indicator || data.keyword || item.q, meta = item.lookup;
        const keys = Object.keys(data).filter(key => !LOOKUP_FIELDS.has(key) && data[key] && typeof data[key] === 'object');
        if (!keys.length && !meta) {
            renderLookupErrorResult(indicator, data.error || 'This saved lookup has no results.', index, type);
            return;
        }
        Object.assign(data, { indicator, type });
        const wrapper = createResultWrapper(index, data, true);
        const run = IocSearch.createRun({ key: '', index, wrapper, indicator, type, queryType: data.query_type || 'all', results: data, state: 'complete',
            startedAt: meta?.started_at ?? null, restoredAt: item.t ?? null, historyId: Array.isArray(item.data) ? null : item.id, legacy: !meta,
            selected: meta?.selected ?? null, eligible: meta?.eligible ?? null });
        IocSearch.attach(run, wrapper);
        for (const [id, saved] of Object.entries(meta?.sources || {})) {
            IocSearch.setStatus(run, id, ['pending', 'loading'].includes(saved.status) ? 'cancelled' : saved.status, saved.message, { label: saved.label, at: saved.at ?? null, ms: saved.ms ?? null, sent: saved.sent ?? true });
        }
        const seen = new Set();
        for (const key of keys) {
            const id = key === 'cti_mentions' ? 'cti_articles' : key, saved = run.sources.get(id);
            seen.add(id);
            const payload = data[key];
            const isWithheld = Boolean(payload && typeof payload === 'object' && (payload.not_saved || payload.lookup_status === 'withheld' || payload.payload_availability === 'withheld'));
            if (isWithheld) {
                const origStatus = saved?.status && saved.status !== 'withheld' ? saved.status : 'withheld';
                const origLabel = origStatus !== 'withheld' && IocSearch.STATUS[origStatus] ? `Original outcome: ${IocSearch.STATUS[origStatus].label}. ` : '';
                const note = `${origLabel}${payload.note || 'The license of this provider does not allow saving its records in the history. Search again to see them.'}`;
                IocSearch.setStatus(run, id, 'withheld', note, { label: saved?.label || sourceLabel(id), at: saved?.at ?? null, ms: saved?.ms ?? null, sent: saved?.sent ?? true, payload_withheld: true, original_status: origStatus });
                showSourceState(run, id);
                continue;
            }
            if (!saved) IocSearch.setStatus(run, id, 'loading', '', { label: sourceLabel(id), sent: true });
            showSourceResult(run, id, { [key]: payload }, { at: saved?.at ?? null, ms: saved?.ms, verdict: saved && STATE_ONLY.has(saved.status) ? saved : null });
        }
        for (const id of run.sources.keys()) if (!seen.has(id)) showSourceState(run, id);
        window.tiCases?.lookupAndRender(wrapper, indicator, type).catch(() => {});
        finishLookup(run);
    }
    const STATE_ONLY = new Set(['key', 'rate', 'timeout', 'error', 'skipped', 'cancelled']);

    function runIocAction(act, wrapper, button) {
        const run = IocSearch.runFor(wrapper);
        if (act === 'copy') {
            window.MantisUtils.copyText(run?.indicator || wrapper.querySelector('.result-entry-title').textContent).then(() => showNotification('Indicator copied.'));
            return;
        }
        if (act === 'keys') { document.getElementById('btn-manage-feeds').click(); return; }
        if (!run) return;
        if (act === 'cancel') cancelIocRun(run);
        else if (act === 'history') document.querySelector(`.nav-item[data-tab="${run.type === 'infra' ? 'infra-history' : 'history'}"]`)?.click();
        else if (act === 'relations') {
            const pane = button.closest('.vt-rel-pane');
            loadVirusTotalRelation(pane.closest('.vt-relations-explorer'), pane, run.index);
        }
        else if (act === 'save') saveBtn.click();
        else if (act === 'retry' || act === 'retry-one') {
            if (run.state === 'running') return;
            const only = act === 'retry-one' ? wrapper.querySelector('.ioc-provider-head').dataset.sourceId : '';
            const ids = [...run.sources.values()].filter(s => !IocSearch.RETIRED.has(s.id)).filter(s => only ? s.id === only : IocSearch.STATUS[s.status].group === 'failed' || s.status === 'cancelled').map(s => s.id);
            if (ids.length) collectSources(run, ids);
        } else if (act === 'case') {
            // A case has several readers, so it does not say what a commercial or withheld source knows.
            const permitted = [...run.sources.values()].filter(s => !window.IocEnterprise.IDS.includes(s.id) && !s.payload_withheld && s.status !== 'withheld');
            const names = group => permitted.filter(s => IocSearch.STATUS[s.status]?.group === group).map(s => s.label).join(', ') || 'None';
            const meta = IocSearch.metaFor(run.results) || {};
            const lookupAt = meta.collected_at || run.restoredAt || run.startedAt || null;
            const lookupRef = run.historyId ? `hist-${run.historyId}` : (lookupAt ? `ts-${lookupAt}` : 'live');
            const collectedIso = lookupAt ? new Date(lookupAt).toISOString() : undefined;
            window.CaseTools.addToCase({
                open: 'indicators',
                items: [
                    window.CaseTools.iocItem(run.indicator, 'A new indicator starts with the assessment Unknown. An existing one is linked and keeps its assessment.'),
                    window.CaseTools.evidenceItem({
                        kind: 'intelligence',
                        title: `IOC Search: ${run.indicator}`,
                        source: 'IOC Search',
                        record_id: `${run.type}:${run.indicator}:${lookupRef}`,
                        collected_at: collectedIso,
                        snapshot: {
                            'Indicator type': IocSearch.typeLabel(run.type),
                            'Lookup reference': lookupRef,
                            'Original lookup time': collectedIso || 'Unknown',
                            'Sources with records': names('results'),
                            'Sources without records': names('empty'),
                            'Failed sources': names('failed'),
                            lookup_outcomes: permitted.filter(source => window.MantisUtils.mayExport(source.id))
                                .map(source => ({
                                    source: source.id,
                                    outcome: IocSearch.STATUS[source.status]?.group || 'other',
                                    retrieved_at: source.at ? new Date(source.at).toISOString() : null,
                                })),
                        },
                    })
                ]
            });
        }
    }


    const AI_META_KEYS = new Set(['indicator', 'type', 'query_type', 'hash_algorithm', 'duration_ms', 'sources_queried', 'error', 'ai_notes', ...LEGACY_FIELDS]);







    const aiCompactValue = (value, depth = 0) => {



        if (value === null || value === undefined) return value;



        if (depth > 7) return '[truncated-depth]';



        if (typeof value === 'string') {



            const text = value.trim();



            return text.length > 900 ? `${text.slice(0, 900)}...[truncated]` : text;



        }



        if (typeof value !== 'object') return value;



        if (Array.isArray(value)) {



            const limit = depth < 3 ? 25 : 12;



            const out = value.slice(0, limit).map(item => aiCompactValue(item, depth + 1));



            if (value.length > limit) out.push(`[${value.length - limit} more item(s) omitted]`);



            return out;



        }



        const entries = Object.entries(value).filter(([, item]) => item !== null && item !== undefined && item !== '');



        const limit = depth < 3 ? 50 : 25;



        const out = {};



        entries.slice(0, limit).forEach(([key, item]) => { out[String(key).slice(0, 80)] = aiCompactValue(item, depth + 1); });



        if (entries.length > limit) out.__omitted_keys = entries.length - limit;



        return out;



    };







    const aiCountFindings = (value) => {



        if (!value || typeof value !== 'object') return 0;



        if (Array.isArray(value)) return value.length;



        for (const key of ['results', 'data', 'records', 'matches', 'articles', 'tweets', 'posts', 'victims', 'pulses', 'detections', 'relationships']) {



            if (Array.isArray(value[key])) return value[key].length;



        }



        return Object.keys(value).filter(key => !['raw', 'normalized', 'meta'].includes(key)).length;



    };







    const aiAddArtifact = (map, type, value, source) => {



        const clean = String(value || '').trim();



        if (!clean) return;



        const key = `${type}:${clean.toLowerCase()}`;



        if (!map.has(key)) map.set(key, { type, value: clean.slice(0, 500), sources: new Set() });



        if (source) map.get(key).sources.add(source);



    };







    const aiExtractArtifacts = (value, source, map, budget = { nodes: 0 }) => {



        if (!value || budget.nodes > 3500 || map.size > 250) return;



        budget.nodes += 1;



        if (typeof value === 'string') {



            const text = value.slice(0, 8000);



            (text.match(/\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b/g) || []).forEach(v => aiAddArtifact(map, 'hash', v.toLowerCase(), source));



            (text.match(/\bCVE-\d{4}-\d{4,7}\b/gi) || []).forEach(v => aiAddArtifact(map, 'cve', v.toUpperCase(), source));



            (text.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || []).forEach(v => aiAddArtifact(map, 'ip', v, source));



            (text.match(/https?:\/\/[^\s"'<>]+/gi) || []).forEach(v => aiAddArtifact(map, 'url', v.replace(/[),.;]+$/, ''), source));



            (text.match(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b/gi) || [])



                .filter(v => !/^(www\.w3\.org|schema\.org)$/i.test(v))



                .forEach(v => aiAddArtifact(map, 'domain', v.toLowerCase(), source));



            return;



        }



        if (Array.isArray(value)) {



            value.slice(0, 120).forEach(item => aiExtractArtifacts(item, source, map, budget));



            return;



        }



        if (typeof value === 'object') {



            Object.entries(value).slice(0, 160).forEach(([key, item]) => {



                const nextSource = source || String(key || 'result');



                aiExtractArtifacts(item, nextSource, map, budget);



            });



        }



    };







    const buildMantisAiFindingsSnapshot = (results) => {



        if (!results) {



            return { findings: null, providers: [], artifacts: [], meta: { has_raw_findings: false } };



        }



        const providerEntries = [];



        const findings = {};



        const artifactMap = new Map();



        const root = Array.isArray(results) ? { results_array: results } : results;



        const topEntries = Object.entries(root || {});



        topEntries.forEach(([key, value]) => {



            if (AI_META_KEYS.has(key)) return;



            if (!value || typeof value !== 'object') return;



            if (key === 'tip') {  // commercial intelligence, see docs/kaspersky-tip.md
                providerEntries.push({ provider: key, status: 'not_shared_with_ai', count: 0, error: '' });
                return;
            }

            const status = value.error ? 'error' : aiCountFindings(value) > 0 ? 'findings_or_context' : 'no_obvious_findings';



            const count = aiCountFindings(value);



            providerEntries.push({ provider: key, status, count, error: value.error ? String(value.error).slice(0, 240) : '' });



            findings[key] = aiCompactValue(value);



            aiExtractArtifacts(value, key, artifactMap);



        });



        const artifacts = [...artifactMap.values()].slice(0, 180).map(item => ({



            type: item.type,



            value: item.value,



            sources: [...item.sources].slice(0, 8)



        }));



        return {



            findings,



            providers: providerEntries,



            artifacts,



            meta: {



                has_raw_findings: true,



                raw_result_shape: Array.isArray(results) ? 'results_array' : 'single_object',



                raw_top_level_keys: topEntries.length,



                providers_in_snapshot: providerEntries.length,



                artifact_count: artifacts.length,



                omitted_raw_result: true,



                note: 'AI receives this compact evidence snapshot, not the full downloadable JSON.'



            }



        };



    };







    /** Text of a page for an AI request, without commercial intelligence that must not leave MANTIS. */
    const aiWithheldPart = part => part.dataset.aiWithheld !== undefined || part.dataset.aiSource !== undefined && window.MantisUtils.aiWithheld(part.dataset.aiSource);
    window.mantisVisibleText = root => {
        // The mark can be on the page itself or on something around it.
        for (let part = root; part?.dataset; part = part.parentElement) if (aiWithheldPart(part)) return '';
        const parts = [...root.querySelectorAll('[data-ai-withheld], [data-ai-source]')].filter(aiWithheldPart), before = parts.map(part => part.getAttribute('style'));
        parts.forEach(part => part.style.setProperty('display', 'none', 'important'));
        const text = root.innerText || '';
        parts.forEach((part, i) => before[i] === null ? part.removeAttribute('style') : part.setAttribute('style', before[i]));
        return text;
    };
    window.mantisGetState = () => {



        let visibleText = '', pageWithheld = false;



        const paneIds = ['results-container', ...AUXILIARY_PANE_IDS];



        for (const id of paneIds) {



            const el = document.getElementById(id);



            if (el && el.offsetParent !== null) {



                visibleText = window.mantisVisibleText(el).replace(/\s+/g, ' ').trim().slice(0, 6000);
                pageWithheld = !visibleText && (el.innerText || '').trim() !== '';



                break;



            }



        }



        const aiSnapshot = buildMantisAiFindingsSnapshot(currentResults);



        return {



            page: currentTab,



            title: tabTitle ? tabTitle.textContent : '',



            query: {



                value: inputField ? inputField.value.trim() : '',



                keyword_type: activeKeywordType || 'all'



            },



            context_meta: { ...aiSnapshot.meta, ...(pageWithheld ? { page_withheld: true } : {}) },



            providers: aiSnapshot.providers,



            artifacts: aiSnapshot.artifacts,



            findings: aiSnapshot.findings,



            visible_text: visibleText



        };



    };







    window.mantisRunApprovedAction = async (frontendAction) => {



        const action = frontendAction || {};



        const tab = action.tab || 'keyword';



        const value = action.value || '';



        const nav = document.querySelector(`.nav-item[data-tab="${tab}"]`);



        if (nav) nav.click();



        await new Promise(resolve => setTimeout(resolve, 80));







        if (['hash', 'domain', 'ip', 'url', 'keyword', 'infra'].includes(tab)) {






            const _IOC_ACTION_TYPES = ['hash', 'domain', 'ip', 'url', 'keyword'];



            if (_IOC_ACTION_TYPES.includes(tab) && typeof switchToIocSearch === 'function') switchToIocSearch(tab);



            if (inputField) inputField.value = value;



            await performSearch(tab === 'keyword' ? action.keyword_type || 'all' : 'all');



            return;



        }







        if (tab === 'cti') {



            const input = document.getElementById('ca-search');



            if (input) input.value = value;



            window.ctiSetView('recent');



            return;



        }







        if (tab === 'ta' || tab === 'mwtools') {



            window.KnowledgeBase.open(tab === 'mwtools' ? 'malware-tools' : 'threat-actor', '', value);



            return;



        }







        if (tab === 'yara-explorer') {



            const input = document.getElementById('yara-exp-search');



            if (input) input.value = value;



            if (typeof yaraExplorerSearch === 'function') yaraExpRestart();



        }



    };







    searchBtn.addEventListener('click', () => performSearch());



    window.performSearch = performSearch;







    inputField.addEventListener('keypress', (e) => {



        if (e.key === 'Enter') performSearch();



    });







    if (inputField) inputField.addEventListener('input', () => handleRealtimeAutoDetect({ fromInput: true }));







    window.addEventListener('message', (e) => {



        if (e.data && e.data.action === 'mantis_pivot' && e.data.indicator) {



            const val = e.data.indicator;



            const typ = e.data.type || 'auto';



            if (typeof switchToIocSearch === 'function') {



                switchToIocSearch(typ);



            }



            if (inputField) {



                inputField.value = val;



                inputField.focus();



            }



            const viewer = document.getElementById('report-viewer-modal');



            if (viewer) viewer.style.display = 'none';



            performSearch();



        }



    });







    saveBtn.addEventListener('click', () => {



        if (!currentResults) return;







        const lookup = IocSearch.metaFor(currentResults);
        const { data: allowed, removed } = window.IocKaspersky.forExport(currentResults);
        const file = new Blob([JSON.stringify(lookup ? { ...allowed, lookup } : allowed, null, 2)], { type: 'application/json' });
        if (removed) window.showNotification?.(`Not in the file, because the terms of the source do not clearly allow it: ${removed}. An administrator can confirm sources with MANTIS_EXPORT_TERMS_CONFIRMED.`);
        const dataStr = URL.createObjectURL(file);
        const date = new Date().toISOString().replace(/[:.]/g, '-');



        const resultLabel = Array.isArray(currentResults)



            ? 'imported_results'



            : String(currentResults.indicator || inputField?.value || 'result').replace(/[^a-z0-9]/gi, '_');



        const fname = `intel_${currentTab}_${resultLabel}_${date}.json`;







        const downloadAnchorNode = document.createElement('a');



        downloadAnchorNode.setAttribute("href", dataStr);



        downloadAnchorNode.setAttribute("download", fname);



        document.body.appendChild(downloadAnchorNode);



        downloadAnchorNode.click();



        downloadAnchorNode.remove();
        setTimeout(() => URL.revokeObjectURL(dataStr), 10000);



    });







    const renderVtRelationData = (relation, items) => {



        let rendered = false;



        const relationTitle = relation.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());



        let html = `<h4 style="margin-bottom:8px; border-bottom:1px solid rgba(255,255,255,0.1); padding-bottom:4px; color:var(--accent); font-size:0.9rem;">${relationTitle}</h4>`;







        html += `<div style="max-height: 400px; overflow-y:auto; padding-right:8px; display:flex; flex-direction:column; gap:8px;" class="dark-scroll">`;







        if (relation === 'resolutions') {



            rendered = true;



            html += items.map(item => {



                const attr = item.attributes || {};



                const dateStr = attr.date ? new Date(attr.date * 1000).toLocaleString() : 'Unknown';



                const val = attr.ip_address || attr.host_name || '';



                const type = attr.ip_address ? 'ip' : 'domain';



                return `<div style="background:rgba(0,0,0,0.2); padding:8px; border-radius:6px; border:1px solid rgba(255,255,255,0.05); font-size:0.8rem;">



                    <div style="color:var(--text-muted); font-size:0.75rem;"><span class="material-symbols-outlined" aria-hidden="true">schedule</span> ${dateStr}</div>



                    <div style="font-family:var(--font-mono); margin-top:4px;">



                        <a href="#" class="pivot-link" data-type="${type}" data-indicator="${esc(val)}" style="color:var(--accent); text-decoration:none; border-bottom:1px dashed var(--accent); padding-bottom:1px;">${esc(val)}</a>



                    </div>



                </div>`;



            }).join('');



        } else if (relation === 'subdomains') {



            rendered = true;



            html += items.map(item => `<div style="background:rgba(0,0,0,0.2); padding:8px; border-radius:6px; border:1px solid rgba(255,255,255,0.05); font-family:var(--font-mono); font-size:0.8rem;">



                <a href="#" class="pivot-link" data-type="domain" data-indicator="${esc(item.id)}" style="color:var(--accent); text-decoration:none; border-bottom:1px dashed var(--accent); padding-bottom:1px;">${esc(item.id)}</a>



            </div>`).join('');



        } else if (relation === 'compressed_parents') {



            rendered = true;



            html += renderVtCompressedParents(items);



        } else if (relation.endsWith('files') || relation === 'execution_parents' || relation === 'pe_resource_parents') {



            rendered = true;



            html += items.map(item => {



                const attr = item.attributes || {};



                const size = attr.size ? Math.round(attr.size / 1024) + ' KB' : 'Unknown';



                const name = attr.meaningful_name || (attr.names && attr.names[0]) || 'Unknown';



                const displayId = attr.md5 ? attr.md5 : item.id;



                return `<div style="background:rgba(0,0,0,0.2); padding:10px; border-radius:6px; border:1px solid rgba(255,255,255,0.05); font-size:0.8rem;">



                    <div style="font-family:var(--font-mono); margin-bottom:4px; word-break:break-all;">



                        <a href="#" class="pivot-link" data-type="hash" data-indicator="${esc(displayId)}" style="color:var(--accent); text-decoration:none; border-bottom:1px dashed var(--accent); padding-bottom:1px;">${esc(displayId)}</a>



                    </div>



                    <div><strong style="color:var(--text-muted);">Name:</strong> ${esc(name)}</div>



                    <div><strong style="color:var(--text-muted);">Size:</strong> ${size}</div>



                    ${attr.type_description ? `<div><strong style="color:var(--text-muted);">Type:</strong> ${esc(attr.type_description)}</div>` : ''}



                </div>`;



            }).join('');



        } else if (relation.endsWith('domains') || relation.endsWith('ips') || relation.endsWith('urls') || relation === 'redirects_to') {



            rendered = true;



            html += items.map(item => {



                const attr = item.attributes || {};



                let val = '';



                let type = 'domain';



                if (relation.endsWith('domains')) { val = item.id; type = 'domain'; }



                else if (relation.endsWith('ips')) { val = item.id; type = 'ip'; }



                else if (relation.endsWith('urls') || relation === 'redirects_to') { val = attr.url || item.id; type = 'url'; }



                return `<div style="background:rgba(0,0,0,0.2); padding:8px; border-radius:6px; border:1px solid rgba(255,255,255,0.05); font-family:var(--font-mono); font-size:0.8rem; word-break:break-all;">



                    <a href="#" class="pivot-link" data-type="${type}" data-indicator="${esc(val)}" style="color:var(--accent); text-decoration:none; border-bottom:1px dashed var(--accent); padding-bottom:1px;">${esc(val)}</a>



                </div>`;



            }).join('');



        } else if (relation === 'behaviour_summary') {



            rendered = true;



            const attr = items || {};







            if (attr.attack_techniques && Object.keys(attr.attack_techniques).length > 0) {



                html += `<div><h5 style="color:var(--text-main); font-size:0.85rem; margin-bottom:6px;">MITRE ATT&CK</h5><div style="display:flex; flex-direction:column; gap:4px;">`;



                for (const [tCode, tData] of Object.entries(attr.attack_techniques)) {



                    html += `<div style="background:rgba(0,0,0,0.2); padding:6px 10px; border-radius:6px; border:1px solid rgba(255,255,255,0.05); font-size:0.8rem;">



                        <strong style="color:var(--highlight);">${esc(tCode)}</strong> 



                        <span style="color:var(--text-muted); margin-left:6px;">${esc(tData.length > 0 ? tData[0].name : '')}</span>



                    </div>`;



                }



                html += `</div></div>`;



            }







            if (attr.http_conversations && attr.http_conversations.length > 0) {



                html += `<div style="margin-top:10px;"><h5 style="color:var(--text-main); font-size:0.85rem; margin-bottom:6px;">HTTP Conversations</h5><div style="display:flex; flex-direction:column; gap:4px;">`;



                html += attr.http_conversations.map(http => `



                    <div style="background:rgba(0,0,0,0.2); padding:6px 10px; border-radius:6px; border:1px solid rgba(255,255,255,0.05); font-size:0.8rem;">



                        <span style="color:var(--accent); font-weight:600; margin-right:8px;">${esc(http.request_method || 'GET')}</span>



                        <a href="#" class="pivot-link" data-type="url" data-indicator="${esc(http.url)}" style="color:var(--text-main); font-family:var(--font-mono); text-decoration:none; border-bottom:1px dashed var(--text-main);">${esc(http.url)}</a>



                    </div>



                `).join('');



                html += `</div></div>`;



            }







            if (attr.dns_lookups && attr.dns_lookups.length > 0) {



                html += `<div style="margin-top:10px;"><h5 style="color:var(--text-main); font-size:0.85rem; margin-bottom:6px;">DNS Lookups</h5><div style="display:flex; flex-wrap:wrap; gap:4px;">`;



                html += attr.dns_lookups.map(dns => `



                    <div style="background:rgba(0,0,0,0.2); padding:4px 8px; border-radius:4px; border:1px solid rgba(255,255,255,0.05); font-size:0.75rem; font-family:var(--font-mono);">



                        <a href="#" class="pivot-link" data-type="domain" data-indicator="${esc(dns.hostname)}" style="color:var(--accent); text-decoration:none;">${esc(dns.hostname)}</a>



                    </div>



                `).join('');



                html += `</div></div>`;



            }







            if (attr.processes_tree && attr.processes_tree.length > 0) {



                html += `<div style="margin-top:10px;"><h5 style="color:var(--text-main); font-size:0.85rem; margin-bottom:6px;">Processes Created</h5><div style="display:flex; flex-direction:column; gap:4px;">`;



                html += attr.processes_tree.map(proc => `



                    <div style="background:rgba(0,0,0,0.2); padding:6px 10px; border-radius:6px; border:1px solid rgba(255,255,255,0.05); font-size:0.75rem; font-family:var(--font-mono); color:var(--text-muted); word-break:break-all;">



                        ${esc(proc.name)}



                    </div>



                `).join('');



                html += `</div></div>`;



            }



        } else if (relation === 'historical_whois') {



            rendered = true;



            html += items.map(item => {



                const attr = item.attributes || {};



                const dateStr = attr.whois_date ? new Date(attr.whois_date * 1000).toLocaleString() : 'Unknown';



                return `<div style="background:rgba(0,0,0,0.2); padding:10px; border-radius:6px; border:1px solid rgba(255,255,255,0.05); font-size:0.8rem;">



                    <div style="color:var(--text-muted); font-size:0.75rem; margin-bottom:8px;"><span class="material-symbols-outlined" aria-hidden="true">schedule</span> ${dateStr}</div>



                    <pre style="white-space:pre-wrap; font-family:var(--font-mono); font-size:0.75rem; color:var(--text-main); margin:0;">${esc(attr.whois_map ? JSON.stringify(attr.whois_map, null, 2) : (attr.whois_record || ''))}</pre>



                </div>`;



            }).join('');



        } else if (relation === 'historical_ssl_certificates') {



            rendered = true;



            html += items.map(item => {



                const attr = item.attributes || {};



                const issuer = attr.issuer ? Object.entries(attr.issuer).map(([k, v]) => `${k}=${v}`).join(', ') : 'Unknown';



                const subject = attr.subject ? Object.entries(attr.subject).map(([k, v]) => `${k}=${v}`).join(', ') : 'Unknown';



                return `<div style="background:rgba(0,0,0,0.2); padding:10px; border-radius:6px; border:1px solid rgba(255,255,255,0.05); font-size:0.8rem;">



                    <div><strong style="color:var(--text-muted);">Issuer:</strong> ${esc(issuer)}</div>



                    <div style="margin-top:4px;"><strong style="color:var(--text-muted);">Subject:</strong> ${esc(subject)}</div>



                    ${attr.validity ? `<div style="margin-top:4px; font-size:0.75rem; color:var(--text-muted);"><span class="material-symbols-outlined" aria-hidden="true">calendar_today</span> ${esc(attr.validity.not_before)} to ${esc(attr.validity.not_after)}</div>` : ''}



                </div>`;



            }).join('');



        } else if (relation === 'collections' || relation === 'graphs') {



            rendered = true;



            html += items.map(item => {



                const attr = item.attributes || {};



                return `<div style="background:rgba(0,0,0,0.2); padding:10px; border-radius:6px; border:1px solid rgba(255,255,255,0.05); font-size:0.8rem;">



                    <div style="font-weight:600; color:var(--highlight); margin-bottom:4px;">${esc(attr.name || item.id)}</div>



                    ${attr.description ? `<div style="color:var(--text-main); font-size:0.75rem; margin-bottom:6px;">${esc(attr.description)}</div>` : ''}



                    <div style="color:var(--text-muted); font-size:0.75rem;"><span class="material-symbols-outlined" aria-hidden="true">link</span> <a href="https://www.virustotal.com/gui/${relation === 'collections' ? 'collection' : 'graph'}/${esc(item.id)}" target="_blank" style="color:var(--accent); text-decoration:none;">View on VirusTotal</a></div>



                </div>`;



            }).join('');



        }







        if (!rendered) {



            html += renderGenericRecordCards(items);



        }







        html += `</div>`;



        return html;



    };














    // ---------------------------------------------------------------



    // YARA section: Rule Explorer / Sample Scanner / Rule Workbench.



    // All three share the local YARA backend (/api/yara/*); every scan



    // stays on this machine and nothing is submitted externally.



    // ---------------------------------------------------------------



    let yaraReposCache = {};



    let yaraStatusCache = null;







    async function yaraFetchRepos(scope = '') {



        const key = scope || 'all';



        if (yaraReposCache[key]) return yaraReposCache[key];



        const suffix = scope ? `?scope=${encodeURIComponent(scope)}` : '';



        const res = await fetch('/api/yara/repos' + suffix);



        if (!res.ok) throw new Error('Failed to load YARA repositories');



        const data = await res.json();



        yaraReposCache[key] = data.repos || [];



        return yaraReposCache[key];



    }







    async function yaraFetchStatus(force, scope = '') {



        const key = scope || 'all';



        if (!yaraStatusCache) yaraStatusCache = {};



        if (yaraStatusCache[key] && !force) return yaraStatusCache[key];



        const suffix = scope ? `?scope=${encodeURIComponent(scope)}` : '';



        const res = await fetch('/api/yara/status' + suffix);



        if (!res.ok) throw new Error('Failed to load YARA engine status');



        yaraStatusCache[key] = await res.json();



        return yaraStatusCache[key];



    }







    // ---------------- YARA page shell ----------------
    // One pane with three tabs. `yaraPendingView` carries the tab to open
    // when the page is reached from elsewhere (restore, Open in Workbench).
    let yaraPendingView = '';

    function yaraShowView(tab) {
        const pane = document.getElementById('yara-pane');
        if (!pane) return;
        pane.style.display = 'flex';
        pane.querySelectorAll('[data-yara-tab]').forEach(b => b.classList.toggle('active', b.dataset.yaraTab === tab));
        pane.querySelectorAll('.sigma-view').forEach(v => v.classList.toggle('active', v.id === `${tab}-pane`));
        saveNavState(tab);
        window.dispatchEvent(new Event('mantis:subtab'));
        if (tab === 'yara-scanner') openYaraScanner();
        else if (tab === 'yara-workbench') openYaraWorkbench();
        else openYaraExplorer();
    }

    function yaraSwitchTab(tab) {
        if (document.getElementById('yara-pane')?.offsetParent) {
            yaraShowView(tab);
            return;
        }
        yaraPendingView = tab;
        document.querySelector('.nav-item[data-tab="yara-explorer"]')?.click();
    }
    document.querySelectorAll('#yara-pane [data-yara-tab]').forEach(b => b.addEventListener('click', () => yaraShowView(b.dataset.yaraTab)));

    const yaraEngineLabel = (name) => {
        const n = String(name || '').toLowerCase();
        const x = n.includes('yara-x') || n.includes('yarax');
        const classic = n.includes('classic');
        if (x && classic) return 'YARA-X + classic fallback';
        return x ? 'YARA-X' : (classic ? 'Classic libyara' : (name || 'Unknown'));
    };

    // Header statistics always come from the server. Nothing is shown as a
    // number until it has been reported, and failures say so.
    function yaraRenderStats(st) {
        const box = document.getElementById('yara-stats');
        if (!box) return;
        if (!st || typeof st !== 'object') {
            box.innerHTML = '<span>Rule statistics unavailable</span>';
            return;
        }
        const n = v => (v !== null && v !== undefined && v !== '' && Number.isFinite(Number(v))) ? Number(v).toLocaleString() : '—';
        const hasRepos = st.repositories !== null && st.repositories !== undefined && Number.isFinite(Number(st.repositories));
        const repoCount = hasRepos ? Number(st.repositories).toLocaleString() : (Array.isArray(st.repos) ? st.repos.length.toLocaleString() : '—');
        const engines = (st.engines_available || [st.engine]).filter(Boolean).join('+');
        const indexing = Boolean(st.indexing_in_progress);
        box.innerHTML = `
            <span title="Rules found in all rule files"><strong>${n(st.rules)}</strong> indexed${indexing ? ' so far' : ''}</span>
            <span title="Rules that compile (syntax valid) and are used for scanning"><strong>${n(st.valid)}</strong> syntax valid</span>
            ${Number(st.invalid) ? `<span title="Rules that do not compile. They are listed but never used for scanning."><strong>${n(st.invalid)}</strong> invalid</span>` : ''}
            <span title="Rule repositories on this server"><strong>${indexing ? `${n(st.indexed_repositories)} of ${repoCount}` : repoCount}</strong> repositories</span>
            <span title="Rules are compiled with YARA-X. Rules it rejects are retried with classic libyara. The Explorer, Scanner, and Workbench all use the same engines.">Engine: <strong>${esc(yaraEngineLabel(engines))}</strong></span>`;
    }

    async function yaraRefreshStats(force = true) {
        try {
            const st = await yaraFetchStatus(force, 'explorer');
            yaraRenderStats(st);
            return st;
        } catch (e) {
            console.warn('YARA status error:', e);
            yaraRenderStats(null);
            return null;
        }
    }

    // Repositories with rule counts; names only if statistics are unavailable.
    async function yaraRepoList(st, scope) {
        if (st && st.repos) return st.repos.map(r => ({ id: r.id, name: r.label || r.id, count: r.built ? r.rules : undefined }));
        return (await yaraFetchRepos(scope)).map(r => ({ id: r.id, name: r.label || r.id }));
    }

    const yaraEmpty = (icon, title, text = '') => `<div class="hd-empty"><span class="material-symbols-outlined" aria-hidden="true">${icon}</span><h3>${title}</h3>${text ? `<p>${text}</p>` : ''}</div>`;
    const yaraLoading = (text) => `<div class="hd-empty"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span><p>${text}</p></div>`;
    // Rule names are long identifiers: let them wrap at underscores.
    const yaraNameHtml = (name) => esc(window.MantisUtils.yaraDisplayName(name));
    const yaraBaseName = (file) => String(file || '').split(/[\\/]/).pop();

    function yaraDownloadText(text, filename) {
        const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
        const link = document.createElement('a');
        link.href = url;
        link.download = filename;
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    // ---------------- Rules Explorer ----------------
    let yaraExpTimer = null;
    let yaraExpSeq = 0;
    let yaraExpBound = false;
    let yaraExpPage = 1;
    let yaraExpRepos = [];
    const yaraExpSelected = new Set(); // empty = all repositories
    const YARA_EXP_PAGE_SIZE = 48;

    const yaraExpStatusValue = () => document.getElementById('yara-exp-status')?.value || 'all';
    const yaraExpRegex = () => !!document.getElementById('yara-exp-regex')?.checked;
    const yaraExpRestart = () => { yaraExpPage = 1; return yaraExplorerSearch(); };

    // Persist the explorer scope so a refresh or tab revisit restores the
    // analyst's last view.
    const saveYaraScope = () => {
        try {
            sessionStorage.setItem('mantis_yara_scope', JSON.stringify({
                repos: [...yaraExpSelected],
                q: (document.getElementById('yara-exp-search')?.value || ''),
                st: yaraExpStatusValue(),
                rx: yaraExpRegex()
            }));
        } catch (e) { /* storage unavailable - pane simply resets */ }
    };

    function restoreYaraScope() {
        let saved = null;
        try { saved = JSON.parse(sessionStorage.getItem('mantis_yara_scope') || 'null'); } catch (e) { return; }
        if (!saved || typeof saved !== 'object') return;
        if (typeof saved.q === 'string') document.getElementById('yara-exp-search').value = saved.q;
        document.getElementById('yara-exp-regex').checked = saved.rx === true;
        if (['all', 'valid', 'invalid'].includes(saved.st)) document.getElementById('yara-exp-status').value = saved.st;
        (Array.isArray(saved.repos) ? saved.repos : []).forEach(id => yaraExpSelected.add(id));
    }

    async function yaraExplorerBulkAction(action) {
        const chosen = yaraExpSelected.size ? yaraExpRepos.filter(r => yaraExpSelected.has(r.id)) : yaraExpRepos;
        const repos = chosen.map(r => r.id);
        if (!repos.length) {
            showNotification('No rule repositories are available.');
            return;
        }
        const scopeText = yaraExpSelected.size ? chosen.map(r => r.name).join(', ') : `all ${repos.length} repositories`;
        const deleting = action === 'delete-invalid';
        const button = document.getElementById(deleting ? 'yara-exp-delete-invalid' : 'yara-exp-download-valid');
        if (!button) return;
        if (deleting) {
            try {
                const countRes = await fetch(`/api/yara/rules/search?repos=${encodeURIComponent(repos.join(','))}&status=invalid&limit=1`);
                const countData = await countRes.json();
                if (!countRes.ok || countData.error) throw new Error(countData.detail || countData.error || 'Could not count invalid rules');
                if (!countData.total) {
                    showNotification(`No invalid rules in ${scopeText}.`);
                    return;
                }
                if (!confirm(`Permanently delete ${Number(countData.total).toLocaleString()} invalid rule(s) from ${scopeText}?\n\nDeleted rules are recorded so repository updates do not restore them.`)) return;
            } catch (e) {
                showNotification('Could not check invalid rules: ' + e.message);
                return;
            }
        }
        const original = button.innerHTML;
        button.disabled = true;
        button.innerHTML = `<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> ${deleting ? 'Deleting...' : 'Preparing ZIP...'}`;
        try {
            const res = await fetch(`/api/yara/rules/${deleting ? 'delete-invalid' : 'export-valid'}`, {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ repos })
            });
            if (!res.ok) {
                const error = await res.json().catch(() => ({}));
                throw new Error(error.detail || `Request failed (HTTP ${res.status})`);
            }
            if (deleting) {
                const result = await res.json();
                showNotification(`Deleted ${result.deleted} invalid rule(s).`);
                await yaraExpRestart();
                await yaraExpRefreshRepos();
            } else {
                const blob = await res.blob();
                const url = URL.createObjectURL(blob);
                const link = document.createElement('a');
                link.href = url;
                link.download = 'mantis-valid-yara-rules.zip';
                document.body.appendChild(link);
                link.click();
                link.remove();
                setTimeout(() => URL.revokeObjectURL(url), 60000);
                const withheld = Number(res.headers.get('X-YARA-Rules-Withheld')) || 0;
                showNotification(`Downloaded ${res.headers.get('X-YARA-Rule-Count') || 'valid'} rules as a ZIP. Licenses are listed in LICENSES.csv.${withheld ? ` Not included: ${withheld} ${withheld === 1 ? 'rule' : 'rules'} whose author limits the sharing.` : ''}`);
            }
        } catch (e) {
            showNotification(`${deleting ? 'Delete' : 'Download'} failed: ${e.message}`);
        } finally {
            button.disabled = false;
            button.innerHTML = original;
            document.getElementById('yara-exp-more')?.removeAttribute('open');
        }
    }

    let _yaraInitPollTimer = null;
    let _yaraLastIndexedRepos = -1;

    function _yaraRenderInitBanner(st) {
        const grid = document.getElementById('yara-exp-grid');
        if (!grid || !grid.parentElement) return;
        let banner = document.getElementById('yara-exp-init-banner');
        if (!(st && st.indexing_in_progress)) {
            banner?.remove();
            return;
        }
        if (!banner) {
            banner = document.createElement('div');
            banner.id = 'yara-exp-init-banner';
            banner.className = 'hd-alert info';
            banner.setAttribute('role', 'status');
            grid.parentElement.insertBefore(banner, grid);
        }
        const prog = st.init_progress || {};
        const phase = prog.phase === 'compiling_and_validating' ? 'Compiling and validating rules' : 'Loading the saved rule index';
        const current = prog.current_repo_label || prog.current_repo || '';
        const done = Number(prog.completed_repos ?? st.indexed_repositories ?? 0);
        const total = Number(prog.total_repos ?? st.repositories ?? 0);
        MantisUtils.showProgress(banner, { percent: total ? 100 * done / total : null, label: `${phase}${current ? `: ${current}` : ''}`, detail: `${done} of ${total || '?'} repositories ready. Rules appear as each one finishes.` });
    }

    function _yaraScheduleInitPoll() {
        if (_yaraInitPollTimer) return;
        _yaraInitPollTimer = setTimeout(async () => {
            _yaraInitPollTimer = null;
            if (!document.getElementById('yara-explorer-pane')?.offsetParent) return;
            const st = await yaraRefreshStats();
            if (!st) {
                _yaraScheduleInitPoll();
                return;
            }
            _yaraRenderInitBanner(st);
            const nowIndexed = Number(st.indexed_repositories || 0);
            if (nowIndexed !== _yaraLastIndexedRepos || !st.indexing_in_progress) {
                _yaraLastIndexedRepos = nowIndexed;
                await yaraExpRenderRepos(st);
                await yaraExplorerSearch({ skipScopeSave: true, silent: true });
            }
            if (st.indexing_in_progress) _yaraScheduleInitPoll();
        }, 1500);
    }

    async function yaraExpRenderRepos(st) {
        try {
            yaraExpRepos = await yaraRepoList(st, 'explorer');
        } catch (e) { return; /* searching all repositories still works */ }
        const known = new Set(yaraExpRepos.map(r => r.id));
        [...yaraExpSelected].forEach(id => { if (!known.has(id)) yaraExpSelected.delete(id); });
        window.renderRepoFilter(document.getElementById('yara-exp-repos'), yaraExpRepos, yaraExpSelected, yaraExpRestart);
    }

    async function yaraExpRefreshRepos() {
        await yaraExpRenderRepos(await yaraRefreshStats());
    }

    async function openYaraExplorer() {
        const grid = document.getElementById('yara-exp-grid');
        if (!yaraExpBound) {
            yaraExpBound = true;
            grid.innerHTML = yaraLoading('Loading rules...');
            restoreYaraScope();
            const input = document.getElementById('yara-exp-search');
            input.addEventListener('input', () => {
                clearTimeout(yaraExpTimer);
                yaraExpTimer = setTimeout(yaraExpRestart, 300);
            });
            input.addEventListener('keydown', (e) => {
                if (e.key !== 'Enter') return;
                clearTimeout(yaraExpTimer);
                yaraExpRestart();
            });
            document.getElementById('yara-exp-status').addEventListener('change', yaraExpRestart);
            document.getElementById('yara-exp-regex').addEventListener('change', yaraExpRestart);
            document.getElementById('yara-exp-create-rule').addEventListener('click', yaraOpenCreateRuleModal);
            document.getElementById('yara-exp-download-valid').addEventListener('click', () => yaraExplorerBulkAction('export-valid'));
            document.getElementById('yara-exp-delete-invalid').addEventListener('click', () => yaraExplorerBulkAction('delete-invalid'));
            const more = document.getElementById('yara-exp-more');
            document.addEventListener('click', (e) => { if (more.open && !more.contains(e.target)) more.open = false; });
            grid.addEventListener('click', (e) => {
                const card = e.target.closest('[data-rule]');
                if (card) yaraOpenRuleModal(card.dataset.repo, card.dataset.rule, card.dataset.ns);
            });
        }
        const st = await yaraRefreshStats();
        if (st) {
            _yaraLastIndexedRepos = Number(st.indexed_repositories || 0);
            _yaraRenderInitBanner(st);
            if (st.indexing_in_progress) _yaraScheduleInitPoll();
        }
        await yaraExpRenderRepos(st);
        await yaraExplorerSearch();
    }

    function yaraExpPager(total) {
        window.renderPager(document.getElementById('yara-exp-pagination'), {
            page: yaraExpPage, pageSize: YARA_EXP_PAGE_SIZE, total, noun: 'rules',
            onGo: (page) => {
                yaraExpPage = page;
                yaraExplorerSearch();
                document.getElementById('yara-pane').scrollTop = 0;
            },
        });
    }

    function yaraExpEmptyState(q) {
        const st = yaraExpStatusValue();
        if (st === 'invalid' && !q) return yaraEmpty('check_circle', 'No Invalid Rules', 'Every rule in the current selection compiles.');
        if (q) return yaraEmpty('folder_open', 'No Rules Found', `Nothing matches &ldquo;${esc(q)}&rdquo;${st === 'all' ? '' : ` with status ${st}`}. Adjust the search or filters.`);
        return yaraEmpty('folder_open', 'No Rules Found', 'The selected repositories have no rules yet. Create one with New Rule, or select other repositories.');
    }

    function yaraRuleCard(r) {
        const ok = r.compile_status === 'valid';
        const meta = r.meta || {};
        const rights = r.rights || {};
        const desc = String(meta.description || meta.desc || '');
        const nStrings = (r.strings || []).length;
        const firstError = !ok && r.compile_errors && r.compile_errors[0]
            ? String(r.compile_errors[0].message || '').split('\n')[0] : '';
        const matched = r.matched_on && r.matched_on !== 'Browse'
            ? `<span class="sigma-card-tag">Matched ${esc(r.matched_on)}${r.matched_value ? `: ${esc(r.matched_value)}` : ''}</span>` : '';
        const tags = (Array.isArray(r.tags) ? r.tags : []).slice(0, 3).map(t => `<span class="sigma-card-tag">${esc(t)}</span>`).join('');
        const engTag = ok && r.compile_engine ? ` (${r.compile_engine === 'classic' ? 'libyara' : 'YARA-X'})` : '';
        const tlpBadge = rights.sharing_tlp
            ? `<span class="sigma-badge ${rights.restricted ? 'high' : 'status'}" title="${rights.restricted ? 'Sharing restricted by author' : 'Author sharing level'}">${esc(rights.sharing_tlp)}</span>` : '';
        const dupBadge = Number(r.duplicate_repos_count || 0) > 0
            ? `<span class="sigma-card-tag" title="Same rule name exists in ${r.duplicate_repos_count + 1} repositories">In ${r.duplicate_repos_count + 1} repos</span>` : '';
        const licTag = rights.license ? `<span class="sigma-card-logsource hd-clip" title="License: ${esc(rights.license)}">${esc(rights.license)}</span>` : '';
        return `
            <article class="sigma-rule-card" data-repo="${esc(r.repository)}" data-rule="${esc(r.rule)}" data-ns="${esc(r.namespace || '')}">
                <div>
                    <div class="sigma-card-top">
                        <h4 class="sigma-rule-card-title" title="${esc(r.rule)}">${yaraNameHtml(r.rule)}</h4>
                        <div class="sigma-card-badges">${tlpBadge}<span class="sigma-badge ${ok ? 'valid' : 'critical'}" title="${ok ? 'Compiles cleanly (syntax valid; does not prove detection effectiveness)' : 'Compilation error'}">${ok ? `Syntax Valid${engTag}` : 'Invalid'}</span></div>
                    </div>
                    <p class="sigma-rule-card-desc">${firstError ? `Does not compile: ${esc(firstError)}` : esc(desc || 'No description provided.')}</p>
                    <div class="sigma-card-meta-row">
                        <span class="sigma-card-repo-pill" title="${r.built_at ? `Indexed ${esc(r.built_at)}` : ''}"><span class="material-symbols-outlined" aria-hidden="true">layers</span> ${esc(r.repository_label || r.repository)}</span>
                        <span class="sigma-card-logsource">${nStrings} string${nStrings === 1 ? '' : 's'}</span>
                        <span class="sigma-card-logsource hd-mono hd-clip" title="${esc(r.file || '')}">${esc(yaraBaseName(r.file))}</span>
                        ${licTag}
                    </div>
                    ${matched || dupBadge || tags ? `<div class="sigma-card-tags">${matched}${dupBadge}${tags}</div>` : ''}
                </div>
                <div class="sigma-card-footer">
                    <span class="hd-clip"><span class="material-symbols-outlined" aria-hidden="true">manage_accounts</span> ${esc(meta.author || 'Author not specified')}</span>
                    <button type="button" class="sigma-card-inspect-btn" title="Inspect rule" aria-label="Inspect ${esc(r.rule)}"><span class="material-symbols-outlined" aria-hidden="true">arrow_forward</span></button>
                </div>
            </article>`;
    }

    async function yaraExplorerSearch(options = {}) {
        const grid = document.getElementById('yara-exp-grid');
        if (!grid) return;
        const q = (document.getElementById('yara-exp-search')?.value || '').trim();
        if (!options.skipScopeSave) saveYaraScope();
        const mySeq = ++yaraExpSeq;
        if (!options.silent) {
            grid.innerHTML = yaraLoading('Loading rules...');
            yaraExpPager(0);
        }
        try {
            const params = new URLSearchParams({
                q, repos: [...yaraExpSelected].join(','), limit: YARA_EXP_PAGE_SIZE, offset: (yaraExpPage - 1) * YARA_EXP_PAGE_SIZE,
                status: yaraExpStatusValue(), regex: yaraExpRegex() ? 1 : 0, allow_partial: 1,
            });
            const res = await fetch('/api/yara/rules/search?' + params);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();
            if (mySeq !== yaraExpSeq) return;
            if (data.error) throw new Error(data.error);
            if (data.indexing_in_progress) {
                _yaraRenderInitBanner({ indexing_in_progress: true, init_progress: data.init_progress || {} });
                _yaraScheduleInitPoll();
            }
            const results = data.results || [];
            grid.innerHTML = results.length ? results.map(yaraRuleCard).join('')
                : (data.indexing_in_progress ? yaraLoading('Rules appear here as each repository finishes indexing.') : yaraExpEmptyState(q));
            yaraExpPager(Number(data.total || 0));
        } catch (e) {
            if (mySeq !== yaraExpSeq) return;
            grid.innerHTML = yaraEmpty('error', 'Search Failed', esc(e.message));
            yaraExpPager(0);
        }
    }

    // ---------------- Rule details ----------------
    let yaraModalState = { mode: 'view', isNew: false, repo: 'custom', rule: '', file: '', namespace: '', rawSource: '', draft: null };
    let yaraModalSeq = 0;
    let yaraModalListenersBound = false;

    const yaraModalSource = () => yaraModalState.draft ?? yaraModalState.rawSource ?? '';
    const yaraModalDirty = () => yaraModalState.draft !== null && yaraModalState.draft !== yaraModalState.rawSource;
    const yaraIsCustomRepo = (repo) => repo === 'custom';

    function yaraModalAlert(kind, html) {
        const box = document.getElementById('yara-rule-modal-val-alert');
        box.className = `hd-alert ${kind || ''}`;
        box.innerHTML = html || '';
        box.style.display = html ? '' : 'none';
    }

    function yaraCloseModal(force = false) {
        const overlay = document.getElementById('yara-rule-modal-overlay');
        if (overlay.style.display === 'none') return true;
        if (!force && yaraModalDirty() && !confirm('Discard your unsaved changes to this rule?')) return false;
        yaraModalSeq++;
        yaraModalState.draft = null;
        overlay.style.display = 'none';
        return true;
    }

    function yaraEnsureModalListenersBound() {
        if (yaraModalListenersBound) return;
        yaraModalListenersBound = true;
        const $ = (id) => document.getElementById('yara-rule-modal-' + id);
        const overlay = $('overlay');
        $('close').addEventListener('click', () => yaraCloseModal());
        overlay.addEventListener('click', (e) => { if (e.target === overlay) yaraCloseModal(); });
        document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && overlay.style.display !== 'none') yaraCloseModal(); });
        $('copy').addEventListener('click', () => {
            if (!navigator.clipboard?.writeText) {
                showNotification('Clipboard access unavailable');
                return;
            }
            navigator.clipboard.writeText(yaraModalSource())
                .then(() => showNotification('Rule copied to clipboard'))
                .catch(() => showNotification('Clipboard access unavailable'));
        });
        $('download').addEventListener('click', () => yaraDownloadText(yaraModalSource(), `${yaraModalState.rule || 'rule'}.yar`));
        $('workbench').addEventListener('click', () => {
            const { repo, rule, file } = yaraModalState;
            if (!yaraOpenInWorkbench(yaraModalSource(), repo, yaraBaseName(file) || `${rule}.yar`)) return;
            yaraCloseModal(true);
        });
        $('ai-fix-btn').addEventListener('click', yaraAiFixModalRule);
        $('tab-view').addEventListener('click', () => yaraSetModalMode('view'));
        $('tab-edit').addEventListener('click', () => yaraSetModalMode('edit'));
        $('validate-btn').addEventListener('click', yaraValidateModalRule);
        $('save').addEventListener('click', yaraSaveModalRule);
        $('delete').addEventListener('click', yaraDeleteModalRule);
        $('create-repo').addEventListener('change', yaraUpdateSaveNote);
        const editor = $('editor');
        const gutter = $('gutter');
        [editor, $('source')].forEach(el => el.addEventListener('scroll', () => { gutter.scrollTop = el.scrollTop; }));
        editor.addEventListener('input', () => {
            yaraModalState.draft = editor.value;
            yaraUpdateModalGutter();
        });
    }

    function yaraUpdateModalGutter() {
        const gutter = document.getElementById('yara-rule-modal-gutter');
        const count = yaraModalSource().split('\n').length;
        gutter.textContent = Array.from({ length: count }, (_, i) => i + 1).join('\n');
        const visible = document.getElementById(yaraModalState.mode === 'edit' ? 'yara-rule-modal-editor' : 'yara-rule-modal-source');
        gutter.scrollTop = visible.scrollTop;
        document.getElementById('yara-rule-modal-draft').hidden = !yaraModalDirty();
    }

    // Upstream rules can be saved as a custom copy (default) or changed in the
    // local clone; custom rules are edited in place.
    function yaraRenderSaveTargets() {
        const { isNew, repo, file, rule } = yaraModalState;
        const select = document.getElementById('yara-rule-modal-create-repo');
        const name = document.getElementById('yara-rule-modal-create-filename');
        const others = yaraExpRepos.filter(r => !yaraIsCustomRepo(r.id));
        const current = yaraExpRepos.find(r => r.id === repo);
        let options = [['custom', 'Custom rules']];
        if (isNew) options = options.concat(others.map(r => [r.id, `${r.name} (local copy)`]));
        else if (!yaraIsCustomRepo(repo)) options.push([repo, `${current?.name || repo} (edit local copy)`]);
        select.innerHTML = options.map(([id, label]) => `<option value="${esc(id)}">${esc(label)}</option>`).join('');
        select.value = 'custom';
        name.value = isNew ? (file || '') : (yaraIsCustomRepo(repo) ? file : `${rule}.yar`);
        yaraUpdateSaveNote();
    }

    function yaraUpdateSaveNote() {
        const { isNew, repo, file, rule } = yaraModalState;
        const target = document.getElementById('yara-rule-modal-create-repo').value || 'custom';
        const name = document.getElementById('yara-rule-modal-create-filename');
        const inPlace = !isNew && target === repo;
        name.disabled = inPlace;
        if (inPlace) name.value = file;
        else if (name.value === file && !isNew) name.value = `${rule}.yar`;
        document.getElementById('yara-rule-modal-save-note').textContent = yaraIsCustomRepo(target)
            ? (inPlace ? 'Updates this custom rule.' : 'Saved as your own rule. Repository updates never change custom rules.')
            : 'Changes the local copy of an upstream repository. The next repository update may overwrite it.';
    }

    function yaraSetModalMode(mode) {
        const { isNew } = yaraModalState;
        if (isNew) mode = 'edit';
        yaraModalState.mode = mode;
        const isEdit = mode === 'edit';
        const $ = (id) => document.getElementById('yara-rule-modal-' + id);
        $('tab-view').classList.toggle('active', !isEdit);
        $('tab-view').disabled = isNew;
        $('case').style.display = isNew ? 'none' : ''; // a rule that is not saved yet has no source to refer to
        $('tab-edit').classList.toggle('active', isEdit);
        const editor = $('editor');
        const source = $('source');
        source.style.display = isEdit ? 'none' : '';
        editor.style.display = isEdit ? '' : 'none';
        if (isEdit) {
            if (editor.value !== yaraModalSource()) editor.value = yaraModalSource();
            yaraRenderSaveTargets();
        } else {
            source.innerHTML = yaraHighlightSrc(yaraModalSource());
            yaraModalAlert();
        }
        $('overlay').dataset.mode = mode;
        $('create-bar').style.display = isEdit ? '' : 'none';
        $('validate-btn').style.display = isEdit ? '' : 'none';
        $('save').style.display = isEdit ? '' : 'none';
        $('save-text').textContent = isNew ? 'Create Rule' : 'Validate & Save';
        $('delete').style.display = isNew ? 'none' : '';
        $('meta').style.display = isNew ? 'none' : '';
        yaraUpdateModalGutter();
        window.MantisAIGate?.apply();
    }

    const yaraErrorList = (errors, fallback) => `<ul>${(errors || []).map(e => `<li>${e.line ? `Line ${esc(String(e.line))}: ` : ''}${esc(e.message || fallback)}</li>`).join('') || `<li>${fallback}</li>`}</ul>`;

    async function yaraAiFixModalRule() {
        const seq = yaraModalSeq;
        const source = yaraModalSource();
        const button = document.getElementById('yara-rule-modal-ai-fix-btn');
        if (!source.trim()) {
            showNotification('Cannot run AI Fix on an empty rule');
            return;
        }
        const original = button.innerHTML;
        button.disabled = true;
        button.innerHTML = '<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Fixing...';
        yaraModalAlert('info', 'MANTIS AI is analyzing the rule...');
        try {
            const res = await fetch('/api/ai/yara/auto-fix', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ source, max_iterations: 5 })
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
            if (seq !== yaraModalSeq) return;
            if (yaraModalSource() !== source) {
                yaraModalAlert('info', 'The rule changed while AI Fix was running, so its result was not applied. Run it again.');
                return;
            }
            const fixed = data.working_source || data.fixed_source;
            const valid = (data.compile_status || '').includes('PASS') || data.final_validation?.valid;
            if (data.changed && fixed && fixed !== source) {
                yaraModalState.draft = fixed;
                yaraSetModalMode('edit');
                yaraModalAlert(valid ? 'ok' : 'error', `<strong>${valid ? 'Fix applied. The rule compiles.' : 'Changes applied, but the rule still does not compile.'}</strong> ${esc(data.stopped_reason || data.reason || '')} Review the changes before saving.${valid ? '' : yaraErrorList(data.final_validation?.errors, 'Compilation rejected')}`);
            } else if (valid) {
                yaraModalAlert('ok', 'The rule already compiles. No changes were needed.');
            } else {
                yaraModalAlert('error', `<strong>${data.ai_error ? 'AI Fix did not run.' : 'AI could not fix every error.'}</strong>${data.ai_error ? ` ${esc(data.ai_error)}` : ''}${yaraErrorList(data.final_validation?.errors, 'Compilation rejected')}`);
            }
        } catch (err) {
            if (seq === yaraModalSeq) yaraModalAlert('error', `AI Fix failed: ${esc(err.message)}`);
        } finally {
            button.disabled = false;
            button.innerHTML = original;
            window.MantisAIGate?.refresh();
        }
    }

    async function yaraValidateModalRule() {
        const source = yaraModalSource();
        if (!source.trim()) {
            yaraModalAlert('error', 'The rule is empty.');
            return;
        }
        yaraModalAlert('info', 'Validating...');
        try {
            const res = await fetch('/api/yara/validate', {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ source })
            });
            const data = await res.json();
            if (data.valid) {
                yaraModalAlert('ok', `Valid. Compiles with ${esc(yaraEngineLabel(data.engine))}.`);
            } else {
                yaraModalAlert('error', `<strong>Does not compile</strong>${yaraErrorList(data.errors, 'Syntax error')}
                    <button type="button" class="sigma-btn-secondary" id="yara-alert-ai-fix-cta"><span class="material-symbols-outlined" aria-hidden="true">auto_awesome</span> Fix with AI</button>`);
                document.getElementById('yara-alert-ai-fix-cta').addEventListener('click', yaraAiFixModalRule);
                window.MantisAIGate?.apply();
            }
        } catch (e) {
            yaraModalAlert('error', `Validation failed: ${esc(e.message)}`);
        }
    }

    async function yaraSaveModalRule() {
        const source = yaraModalSource();
        if (!source.trim()) {
            yaraModalAlert('error', 'The rule is empty.');
            return;
        }
        const { isNew, repo, rule } = yaraModalState;
        const target = document.getElementById('yara-rule-modal-create-repo').value || 'custom';
        const asNew = isNew || target !== repo;
        const file = asNew ? document.getElementById('yara-rule-modal-create-filename').value.trim() : yaraModalState.file;
        const button = document.getElementById('yara-rule-modal-save');
        const send = (overwrite) => fetch('/api/yara/rule/save', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ repo: target, rule: asNew ? '' : rule, file, source, is_new: asNew, overwrite })
        });
        button.disabled = true;
        try {
            // A new file must never silently replace an existing one.
            let res = await send(!asNew);
            if (res.status === 409) {
                if (!confirm(`"${file}" already exists in this repository. Replace it?`)) return;
                res = await send(true);
            }
            const data = await res.json().catch(() => ({}));
            if (!res.ok) throw new Error(data.detail || data.error || `HTTP ${res.status}`);
            showNotification(asNew ? `Rule saved to ${target === 'custom' ? 'custom rules' : target}` : 'Rule updated');
            yaraCloseModal(true);
            await yaraExplorerSearch();
            await yaraExpRefreshRepos();
        } catch (e) {
            yaraModalAlert('error', `<strong>Not saved.</strong> ${esc(e.message)}`);
        } finally {
            button.disabled = false;
        }
    }

    async function yaraDeleteModalRule() {
        const { rule, repo, file } = yaraModalState;
        if (!rule || !repo) return;
        if (!confirm(`Permanently delete rule "${rule}" from "${repo}"?\n\nThe rule is removed from disk and recorded so repository updates do not restore it.`)) return;
        const button = document.getElementById('yara-rule-modal-delete');
        button.disabled = true;
        try {
            const res = await fetch('/api/yara/rule', {
                method: 'DELETE', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ repo, rule, file })
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) throw new Error(data.detail || data.error || 'Deletion failed');
            showNotification(`Rule "${rule}" deleted`);
            yaraCloseModal(true);
            await yaraExplorerSearch();
            await yaraExpRefreshRepos();
        } catch (e) {
            yaraModalAlert('error', `Could not delete the rule: ${esc(e.message)}`);
        } finally {
            button.disabled = false;
        }
    }

    function yaraOpenCreateRuleModal() {
        yaraEnsureModalListenersBound();
        yaraModalSeq++;
        const template = `rule New_Threat_Detection {
    meta:
        description = "Describe what this rule detects"
        author = "MANTIS CTI Team"
        date = "${new Date().toISOString().split('T')[0]}"

    strings:
        $s1 = "malicious_payload_string" ascii wide

    condition:
        uint16(0) == 0x5a4d and any of them
}`;
        yaraModalState = { mode: 'edit', isNew: true, repo: 'custom', rule: 'New_Threat_Detection', file: 'new_threat_detection.yar', namespace: 'custom', rawSource: template, draft: null };
        document.getElementById('yara-rule-modal-title').textContent = 'New YARA Rule';
        document.getElementById('yara-rule-modal-origin').textContent = 'Custom';
        document.getElementById('yara-rule-modal-overlay').style.display = 'flex';
        yaraModalAlert();
        yaraSetModalMode('edit');
        document.getElementById('yara-rule-modal-editor').focus();
    }

    function yaraRuleMetaHtml(d) {
        const meta = d.meta || {};
        const ok = (d.compile_status || 'valid') === 'valid';
        const section = (label, html) => `<div class="sigma-meta-section"><div class="sigma-meta-label">${label}</div><div class="sigma-meta-val">${html}</div></div>`;
        const none = '<span class="hd-muted">None</span>';
        const urls = [];
        const rest = [];
        Object.entries(meta).forEach(([k, v]) => {
            if (['description', 'desc', 'author', 'date'].includes(k) || /^(yarahub_)?licen[cs]e(_url)?$|tlp$/i.test(k)) return;
            const found = String(v).match(/https?:\/\/[^\s"'<>,]+/g);
            if (found) urls.push(...found);
            else rest.push([k, v]);
        });
        const links = [...new Set(urls)].map(u => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(u)}</a>`).join('');
        const tags = (d.tags || []).map(t => `<span class="sigma-card-tag">${esc(t)}</span>`).join('');
        const nStrings = (d.strings || []).length;
        return section('Repository', `<strong>${esc(d.repository_label || d.repository)}</strong><div class="hd-muted">${yaraIsCustomRepo(d.repository) ? 'Your own rule. Edits are kept.' : 'Upstream rule. Save edits as a custom copy to keep them.'}</div>`)
            + section('Rule Identifier', `<span class="hd-mono">${esc(yaraModalState.rule || '')}</span>`)
            + section('File', `<span class="hd-mono">${esc(d.file || '')}</span>`)
            + section('Validation', `<span class="sigma-badge ${ok ? 'valid' : 'critical'}">${ok ? 'Valid' : 'Invalid'}</span>${ok && d.compile_engine ? ` <span class="hd-muted">Compiled with ${esc(yaraEngineLabel(d.compile_engine))}</span>` : ''}${ok ? '' : yaraErrorList(d.compile_errors, 'Does not compile')}`)
            + section('Description', esc(meta.description || meta.desc || '') || none)
            + section('Author & Date', `${esc(meta.author || 'Not specified')}${meta.date ? ` (${esc(String(meta.date))})` : ''}`)
            + section('License & Sharing', window.MantisUtils.yaraRightsHtml(d.rights))
            + section('Strings', `${nStrings} defined`)
            + section('Tags', tags ? `<div class="sigma-card-tags">${tags}</div>` : none)
            + section('References', links ? `<div class="hd-links">${links}</div>` : none)
            + (rest.length ? section('Other Metadata', `<dl class="hd-meta-list">${rest.map(([k, v]) => `<dt>${esc(k.replace(/_/g, ' '))}</dt><dd>${esc(String(v))}</dd>`).join('')}</dl>`) : '');
    }

    async function yaraOpenRuleModal(repo, rule, namespace) {
        yaraEnsureModalListenersBound();
        if (!yaraCloseModal()) return;
        const seq = ++yaraModalSeq;
        const custom = yaraIsCustomRepo(repo);
        yaraModalState = { mode: 'view', isNew: false, repo, rule, file: '', namespace: namespace || '', rawSource: '', draft: null };
        document.getElementById('yara-rule-modal-title').textContent = window.MantisUtils.yaraDisplayName(rule);
        document.getElementById('yara-rule-modal-origin').textContent = custom ? 'Custom' : 'Upstream';
        document.getElementById('yara-rule-modal-meta').innerHTML = '<span class="hd-muted">Loading...</span>';
        document.getElementById('yara-rule-modal-overlay').style.display = 'flex';
        const controls = ['tab-edit', 'case', 'copy', 'download', 'workbench', 'ai-fix-btn', 'delete'].map(id => document.getElementById('yara-rule-modal-' + id));
        controls.forEach(b => { b.disabled = true; });
        yaraSetModalMode('view');
        document.getElementById('yara-rule-modal-source').scrollTop = 0;
        try {
            const res = await fetch('/api/yara/rule?' + new URLSearchParams({ repo, name: rule, namespace: namespace || '' }));
            const d = await res.json().catch(() => ({}));
            if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);
            if (seq !== yaraModalSeq) return;
            Object.assign(yaraModalState, { rawSource: d.source || '', file: d.file || '', repo: d.repository || repo, rights: d.rights || {}, author: String(d.meta?.author || '') });
            document.getElementById('yara-rule-modal-meta').innerHTML = yaraRuleMetaHtml(d);
            controls.forEach(b => { b.disabled = false; });
            yaraSetModalMode('view');
        } catch (e) {
            if (seq !== yaraModalSeq) return;
            document.getElementById('yara-rule-modal-meta').innerHTML = '';
            yaraModalAlert('error', `Could not load the rule: ${esc(e.message)}`);
        }
    }

    document.getElementById('yara-rule-modal-case')?.addEventListener('click', () => {
        const s = yaraModalState, T = window.CaseTools;
        if (!s?.rawSource) return;
        T.addToCase({ open: 'evidence', onOpen: yaraCloseModal, items: [T.evidenceItem({ kind: 'detection_rule', title: s.rule, source: `YARA, ${s.repo}`, record_id: `yara:${s.repo}/${s.namespace || s.file}/${s.rule}`, snapshot: Object.fromEntries(Object.entries({ file: s.file, author: s.author, license: s.rights?.license || 'Not stated', sharing_level: s.rights?.sharing_tlp, rule: s.rights?.restricted ? 'Not copied. The author limits the sharing of this rule.' : s.rawSource }).filter(([, v]) => v)) })] });
    });

    window.yaraOpenCreateRuleModal = yaraOpenCreateRuleModal;
    window.yaraOpenRuleModal = yaraOpenRuleModal;
    window.yaraOpenRuleInWorkbench = async (repo, rule, namespace) => {
        try {
            const res = await fetch('/api/yara/rule?' + new URLSearchParams({ repo, name: rule, namespace: namespace || '' }));
            const d = await res.json();
            if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);
            yaraOpenInWorkbench(d.source || '', d.repository || '', yaraBaseName(d.file));
        } catch (e) {
            showNotification('Could not load the rule: ' + e.message);
        }
    };

    // ---------------- Sample Scanner ----------------
    let yaraScanBound = false;
    let yaraScanRunning = false;
    let yaraScanRepos = [];
    const yaraScanSelected = new Set(); // empty = all repositories

    async function openYaraScanner() {
        if (!yaraScanBound) {
            yaraScanBound = true;
            const dropzone = document.getElementById('yara-scan-dropzone');
            const input = document.getElementById('yara-scan-file');
            const card = document.getElementById('yara-staged-file-card');
            const stage = (f) => {
                if (f) {
                    const dt = new DataTransfer();
                    dt.items.add(f);
                    input.files = dt.files;
                    document.getElementById('yara-staged-name').textContent = f.name;
                    document.getElementById('yara-staged-size').textContent = yaraHumanSize(f.size);
                } else {
                    input.value = '';
                }
                dropzone.style.display = f ? 'none' : '';
                card.style.display = f ? '' : 'none';
                updateYaraScanSubtitle();
            };
            const browse = () => input.click();
            document.getElementById('yara-scan-browse').addEventListener('click', browse);
            document.getElementById('yara-staged-replace').addEventListener('click', browse);
            document.getElementById('yara-staged-clear-btn').addEventListener('click', () => stage(null));
            input.addEventListener('change', () => stage(input.files[0]));
            [dropzone, card].forEach(zone => {
                zone.addEventListener('dragover', (e) => { e.preventDefault(); zone.classList.add('dragover'); });
                zone.addEventListener('dragleave', () => zone.classList.remove('dragover'));
                zone.addEventListener('drop', (e) => {
                    e.preventDefault();
                    zone.classList.remove('dragover');
                    if (e.dataTransfer?.files?.[0]) stage(e.dataTransfer.files[0]);
                });
            });
            document.getElementById('yara-scan-btn').addEventListener('click', yaraRunScan);
            document.getElementById('yara-scan-results').addEventListener('click', (e) => {
                const btn = e.target.closest('[data-copy]');
                if (btn) navigator.clipboard?.writeText(btn.dataset.copy).then(() => showNotification('Copied to clipboard')).catch(() => showNotification('Clipboard access unavailable'));
            });
        }
        yaraRefreshStats();
        // The scanner can also use staging repositories that the Explorer hides.
        const st = await yaraFetchStatus(true).catch(() => null);
        if (st?.limits?.max_upload_bytes) document.getElementById('yara-scan-limit').textContent = yaraHumanSize(st.limits.max_upload_bytes);
        const bar = document.getElementById('yara-scan-repos');
        try {
            yaraScanRepos = await yaraRepoList(st, '');
            window.renderRepoFilter(bar, yaraScanRepos, yaraScanSelected, updateYaraScanSubtitle, 'all will be used');
        } catch (e) {
            yaraScanRepos = [];
            bar.innerHTML = '<span class="hd-muted">Rule repositories could not be loaded. Reopen this tab to try again.</span>';
        }
        updateYaraScanSubtitle();
    }

    function updateYaraScanSubtitle() {
        const f = document.getElementById('yara-scan-file')?.files?.[0];
        const chosen = yaraScanSelected.size ? yaraScanRepos.filter(r => yaraScanSelected.has(r.id)) : yaraScanRepos;
        const rules = chosen.reduce((sum, r) => sum + Number(r.count || 0), 0);
        const scope = `${yaraScanSelected.size ? '' : 'all '}${chosen.length} ${chosen.length === 1 ? 'repository' : 'repositories'}${rules ? ` (${rules.toLocaleString()} rules)` : ''}`;
        document.getElementById('yara-action-subtitle').textContent = !yaraScanRepos.length ? 'No rule repositories available.'
            : (f ? `Ready to scan against ${scope}.` : `Choose a sample to scan against ${scope}.`);
        document.getElementById('yara-scan-btn').disabled = yaraScanRunning || !f || !chosen.length;
    }

    async function yaraRunScan() {
        const f = document.getElementById('yara-scan-file')?.files?.[0];
        const out = document.getElementById('yara-scan-results');
        const btn = document.getElementById('yara-scan-btn');
        if (!f || yaraScanRunning) return;
        const repos = yaraScanSelected.size ? [...yaraScanSelected] : yaraScanRepos.map(r => r.id);
        const original = btn.innerHTML;
        yaraScanRunning = true;
        btn.disabled = true;
        btn.innerHTML = '<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Scanning...';
        out.innerHTML = `<div class="hd-alert info"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> <span>Scanning ${esc(f.name)}...</span></div>`;
        try {
            const fd = new FormData();
            fd.append('file', f, f.name);
            fd.append('repos', repos.join(','));
            const res = await fetch('/api/yara/scan', { method: 'POST', body: fd });
            if (!res.ok) {
                const err = await res.json().catch(() => ({}));
                throw new Error(err.detail || `HTTP ${res.status}`);
            }
            yaraRenderScan(await res.json());
        } catch (e) {
            out.innerHTML = `<div class="hd-alert error">Scan failed: ${esc(e.message)}</div>`;
        } finally {
            yaraScanRunning = false;
            btn.innerHTML = original;
            updateYaraScanSubtitle();
        }
    }

    function yaraHumanSize(bytes) {
        const n = Number(bytes || 0);
        if (n < 1024) return `${n} bytes`;
        if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
        if (n < 1024 * 1024 * 1024) return `${+(n / 1024 / 1024).toFixed(1)} MB`;
        return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
    }

    function yaraOccurrenceHtml(v, i, shown, total) {
        if (v.error) return `<div class="hd-alert error">${esc(v.error)}</div>`;
        const ctx = [['Before', v.context_before], ['After', v.context_after]].filter(([, c]) => c && c.hex)
            .map(([label, c]) => `<dt>${label} (${esc(c.offset_hex || '')})</dt><dd>${esc(c.hex)}<br>${esc(c.ascii || '')}</dd>`).join('');
        return `<div class="hd-occurrence">
            <div class="hd-muted">Occurrence ${i + 1}${total > shown ? ` of ${total}` : ''}</div>
            <dl class="hd-meta-list hd-mono"><dt>Offset</dt><dd>${esc(v.offset_hex || '')}</dd><dt>Length</dt><dd>${Number(v.length || 0)} bytes</dd><dt>ASCII</dt><dd>${esc(v.ascii || '')}</dd><dt>Hex</dt><dd>${esc(v.hex || '')}</dd></dl>
            ${ctx ? `<details><summary>Surrounding bytes</summary><dl class="hd-meta-list hd-mono">${ctx}</dl></details>` : ''}
        </div>`;
    }

    function yaraMatchCard(m, scanCtx = null) {
        const card = document.createElement('div');
        card.className = 'sigma-panel hd-panel';
        const counts = m.string_counts || {};
        const views = m.string_views || {};
        const sids = Object.keys(views);
        const totalFor = (sid) => counts[sid] || (views[sid] || []).length;
        const occurrences = sids.reduce((a, sid) => a + totalFor(sid), 0);
        const meta = m.meta || {};
        const metaRows = Object.entries(meta).filter(([k]) => k !== 'description' && k !== 'desc').map(([k, v]) => {
            const restricted = /distribution|do not (upload|share)|forbidden|restricted|confidential/i.test(`${k} ${v}`);
            return `<dt>${esc(k)}</dt><dd${restricted ? ' class="hd-restricted"' : ''}>${esc(String(v))}</dd>`;
        }).join('');
        card.innerHTML = `
            <div class="sigma-card-top">
                <h4 class="sigma-rule-card-title">${yaraNameHtml(m.rule)}</h4>
                <span class="sigma-card-repo-pill"><span class="material-symbols-outlined" aria-hidden="true">layers</span> ${esc(m.repository_label || m.repository || '')}</span>
            </div>
            ${meta.description || meta.desc ? `<p class="hd-muted">${esc(String(meta.description || meta.desc))}</p>` : ''}
            <div class="sigma-card-tags">${sids.map(sid => `<span class="sigma-card-tag hd-mono">${esc(sid)} × ${totalFor(sid)}</span>`).join('')}</div>
            ${metaRows ? `<details><summary>Rule metadata</summary><dl class="hd-meta-list">${metaRows}</dl></details>` : ''}
            ${sids.length ? `<details><summary>Matched strings (${sids.length} strings, ${occurrences} occurrences)</summary>
                ${sids.map(sid => `<div class="sigma-meta-label hd-mono">${esc(sid)}</div>${(views[sid] || []).map((v, i) => yaraOccurrenceHtml(v, i, views[sid].length, totalFor(sid))).join('')}`).join('')}
            </details>` : '<p class="hd-muted">Matched without string occurrences.</p>'}
            <div class="hd-pane-actions">
                <button type="button" class="sigma-btn-secondary yara-view-rule"><span class="material-symbols-outlined" aria-hidden="true">code</span> View Rule</button>
                <button type="button" class="sigma-btn-secondary yara-open-wb"><span class="material-symbols-outlined" aria-hidden="true">open_in_new</span> Open in Workbench</button>
                <button type="button" class="sigma-btn-secondary yara-add-case"><span class="material-symbols-outlined" aria-hidden="true">add</span> Add to Case</button>
            </div>`;
        card.querySelector('.yara-view-rule').addEventListener('click', () => yaraOpenRuleModal(m.repository, m.rule, m.namespace || ''));
        card.querySelector('.yara-open-wb').addEventListener('click', () => window.yaraOpenRuleInWorkbench(m.repository, m.rule, m.namespace));
        card.querySelector('.yara-add-case').addEventListener('click', () => {
            if (!window.CaseTools) return;
            const d = scanCtx || {};
            window.CaseTools.addToCase({
                title: 'Add YARA signature match to case',
                open: 'evidence',
                items: [window.CaseTools.evidenceItem({
                    kind: 'observation',
                    title: `YARA match: ${m.rule} on ${d.filename || 'sample'}`,
                    source: `YARA Scanner (${m.repository_label || m.repository || 'local'})`,
                    record_id: `yara-match:${d.sha256 || d.filename || 'sample'}:${m.repository || ''}:${m.rule}`,
                    collected_at: new Date().toISOString(),
                    snapshot: {
                        evidence_type: 'yara_signature_match',
                        rule: m.rule,
                        repository: m.repository_label || m.repository || '',
                        namespace: m.namespace || '',
                        engine: m.engine || d.engine || '',
                        sample_filename: d.filename || '',
                        md5: d.md5 || '',
                        sha1: d.sha1 || '',
                        sha256: d.sha256 || '',
                        matched_strings: sids.slice(0, 20),
                        author: meta.author || '',
                        license: meta.license || meta.yarahub_license || '',
                        sharing_level: meta.tlp || meta.yarahub_rule_sharing_tlp || '',
                        verification: 'Local YARA signature match; requires analyst verification and does not confirm malware identification.',
                    }
                })]
            });
        });
        return card;
    }

    function yaraRenderScan(d) {
        const out = document.getElementById('yara-scan-results');
        if (!out) return;
        const n = v => Number(v || 0).toLocaleString();
        const matched = Number(d.matched_rules || 0);
        const stats = d.repository_stats || [];
        const errors = [...new Set([...(d.errors || []), ...stats.flatMap(r => (r.errors || []).map(e => `${r.label}: ${e}`))])];
        const hash = (label, value) => value ? `<dt>${label}</dt><dd class="hd-mono">${esc(value)} <button type="button" class="hd-copy" data-copy="${esc(value)}" aria-label="Copy ${label}" title="Copy ${label}"><span class="material-symbols-outlined" aria-hidden="true">content_copy</span></button></dd>` : '';
        out.innerHTML = `
            <div class="hd-alert ${matched ? 'warning' : 'ok'}"><span class="material-symbols-outlined" aria-hidden="true">${matched ? 'warning' : 'check_circle'}</span>
                <span><strong>${matched ? `${n(matched)} signature ${matched === 1 ? 'hit' : 'hits'}` : 'No matching rules'}</strong> ${matched ? 'Signature match only — requires analyst verification and does not independently confirm malware identification.' : 'This does not prove the sample is safe.'}</span></div>
            ${errors.length ? `<div class="hd-alert warn"><span class="material-symbols-outlined" aria-hidden="true">info</span><span><strong>The scan was incomplete.</strong> ${errors.map(esc).join('<br>')}</span></div>` : ''}
            <div class="sigma-panel hd-panel">
                <div class="sigma-panel-header"><h3><span class="material-symbols-outlined" aria-hidden="true">draft</span> <span class="hd-mono">${esc(d.filename || 'sample')}</span></h3></div>
                <dl class="hd-meta-list">
                    <dt>Rules scanned</dt><dd>${n(d.rules_scanned)}</dd>
                    <dt>Duration</dt><dd>${esc(String(d.scan_duration_s || 0))} s</dd>
                    <dt>Engine</dt><dd>${esc(yaraEngineLabel(d.engine))}</dd>
                    <dt>Size</dt><dd>${yaraHumanSize(d.size)}</dd>
                    ${hash('MD5', d.md5)}${hash('SHA1', d.sha1)}${hash('SHA256', d.sha256)}
                </dl>
                ${stats.length ? `<div class="sigma-meta-label">Matches by repository</div><div class="sigma-card-tags">${stats.map(r => `<span class="sigma-card-tag">${esc(r.label)}: ${n(r.matches)}</span>`).join('')}</div>` : ''}
            </div>`;
        (d.matches || []).forEach(m => out.appendChild(yaraMatchCard(m, d)));
    }

    // ---------------- Rule Workbench ----------------



    let yaraWbBound = false;



    const YARA_TOKENS = /(\/\/[^\n]*|\/\*[\s\S]*?\*\/)|("(?:[^"\\\n]|\\.)*")|([$#@!][A-Za-z_]\w*\*?|\$\*?)|((?:^|\s)rule\s+)([A-Za-z_]\w*)|\b(0x[0-9a-fA-F]+|\d+(?:KB|MB)?)\b|\b(rule|private|global|meta|strings|condition|import|include|true|false|and|or|not|defined|for|any|all|none|of|them|in|at|contains|icontains|startswith|istartswith|iendswith|endswith|iequals|matches|nocase|ascii|wide|fullword|base64|base64wide|xor|filesize|entrypoint|u?int(?:8|16|32)(?:be)?)\b/gm;

    function yaraHighlightSrc(src) {
        const escHtml = src.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
        const tok = (cls, text) => `<span class="yara-tok-${cls}">${text}</span>`;
        const hl = escHtml.replace(YARA_TOKENS, (m, com, str, vr, rulePre, ruleName, num, kw) => {
            if (com) return tok('com', com);
            if (str) return tok('str', str);
            if (vr) return tok('var', vr);
            if (ruleName) return rulePre.replace('rule', tok('kw', 'rule')) + tok('rule', ruleName);
            if (num) return tok('num', num);
            if (kw) return tok('kw', kw);
            return m;
        });
        return src.endsWith('\n') ? hl + ' ' : hl;
    }

    function yaraEditorSync() {



        const ta = document.getElementById('yara-wb-editor');



        const code = document.getElementById('yara-wb-highlight-code');



        const gutter = document.getElementById('yara-wb-gutter');



        const hl = document.getElementById('yara-wb-highlight');



        if (!ta) return;



        if (code) code.innerHTML = yaraHighlightSrc(ta.value);



        const n = ta.value.split('\n').length;

        const lineCount = document.getElementById('yara-wb-line-count');
        if (lineCount) lineCount.textContent = `${n} line${n === 1 ? '' : 's'}`;

        if (gutter) {



            const g = new Array(n);



            for (let i = 0; i < n; i++) g[i] = String(i + 1);



            gutter.textContent = g.join('\n');



            gutter.scrollTop = ta.scrollTop;



        }



        if (hl) {



            hl.scrollTop = ta.scrollTop;



            hl.scrollLeft = ta.scrollLeft;



        }



    }







    // Coalesce rapid keystrokes into one highlight pass per frame so typing



    // stays responsive on large rules.



    let yaraEditorSyncQueued = false;



    function yaraEditorSyncSoon() {



        if (yaraEditorSyncQueued) return;



        yaraEditorSyncQueued = true;



        requestAnimationFrame(() => { yaraEditorSyncQueued = false; yaraEditorSync(); });



    }







    function yaraEditorGoto(line) {



        const ta = document.getElementById('yara-wb-editor');



        const n = Math.max(1, parseInt(line, 10) || 1);



        const lines = ta.value.split('\n');



        let pos = 0;



        for (let i = 0; i < Math.min(n - 1, lines.length); i++) pos += lines[i].length + 1;



        ta.focus();



        try { ta.setSelectionRange(pos, pos + (lines[n - 1] || '').length); } catch (e) { }



    }







    // Returns false if the analyst keeps the rule already in the editor.
    function yaraOpenInWorkbench(source, repo, file) {
        const current = document.getElementById('yara-wb-editor').value;
        if (current.trim() && current !== source && !confirm('Replace the rule currently in the Workbench editor?')) return false;
        yaraSwitchTab('yara-workbench');
        yaraWorkbenchLoad(source, repo, file);
        return true;
    }

    function yaraWorkbenchLoad(source, repo, file) {
        const ta = document.getElementById('yara-wb-editor');
        ta.value = source || '';
        ta.scrollTop = 0;
        yaraEditorSync();
        document.getElementById('yara-wb-filename').value = file || '';
        document.getElementById('yara-wb-errors').innerHTML = '';
        yaraWbClear(); // results of the previous rule do not apply
    }

    async function openYaraWorkbench() {



        yaraRefreshStats();
        yaraWbRefreshCopyBtn();



        if (!yaraWbBound) {



            yaraWbBound = true;



            const ta = document.getElementById('yara-wb-editor');



            const hl = document.getElementById('yara-wb-highlight');



            const gutter = document.getElementById('yara-wb-gutter');



            ta.addEventListener('input', yaraEditorSyncSoon);



            ta.addEventListener('scroll', () => {



                hl.scrollTop = ta.scrollTop;



                hl.scrollLeft = ta.scrollLeft;



                gutter.scrollTop = ta.scrollTop;



            });



            ta.addEventListener('keydown', (e) => {



                if (e.key === 'Tab') {



                    e.preventDefault();



                    const s = ta.selectionStart, en = ta.selectionEnd;



                    ta.value = ta.value.slice(0, s) + '  ' + ta.value.slice(en);



                    ta.selectionStart = ta.selectionEnd = s + 2;



                    yaraEditorSync();



                } else if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {



                    e.preventDefault();



                    yaraWorkbenchValidate();



                }



            });



            document.getElementById('yara-wb-save').addEventListener('click', yaraWbDownloadRule);



            document.getElementById('yara-wb-browse').addEventListener('click', () => document.getElementById('yara-wb-file').click());



            document.getElementById('yara-wb-file').addEventListener('change', (e) => {



                const f = e.target.files[0];



                if (!f) return;



                const reader = new FileReader();



                reader.onload = (evt) => {



                    document.getElementById('yara-wb-editor').value = String(evt.target.result || '');



                    yaraEditorSync();



                    const nameInput = document.getElementById('yara-wb-filename');



                    if (nameInput && !nameInput.value.trim()) nameInput.value = f.name || 'untitled.yar';



                    document.getElementById('yara-wb-errors').innerHTML = '';



                    yaraWbSetStatus(`Loaded ${f.name}`);



                    showNotification(`Rule loaded: ${f.name}`);



                };



                reader.onerror = () => showNotification('Could not read rule file');



                reader.readAsText(f);



                e.target.value = '';



            });



            document.getElementById('yara-wb-browse-file').addEventListener('click', () => document.getElementById('yara-wb-target-file').click());



            document.getElementById('yara-wb-browse-folder').addEventListener('click', () => document.getElementById('yara-wb-target-folder').click());



            document.getElementById('yara-wb-target-file').addEventListener('change', (e) => {



                yaraWbAddTargetFiles(e.target.files);



                e.target.value = '';



            });



            document.getElementById('yara-wb-target-folder').addEventListener('change', (e) => {



                yaraWbAddTargetFiles(e.target.files);



                e.target.value = '';



            });



            document.getElementById('yara-wb-beautify').addEventListener('click', yaraBeautifyRule);



            document.getElementById('yara-wb-check').addEventListener('click', yaraWorkbenchValidate);



            document.getElementById('yara-wb-execute').addEventListener('click', yaraWbExecute);



            document.getElementById('yara-ai-explain')?.addEventListener('click', yaraAiExplain);



            document.getElementById('yara-ai-error')?.addEventListener('click', yaraAiAnalyzeError);



            document.getElementById('yara-ai-fix')?.addEventListener('click', yaraAiSuggestFix);



            document.getElementById('yara-ai-autofix')?.addEventListener('click', yaraAiAutoFix);



            document.getElementById('yara-ai-test')?.addEventListener('click', yaraAiAnalyzeTest);



            document.getElementById('yara-wb-path')?.addEventListener('input', () => {



                // Typing a path switches to server-path mode (clears staged uploads).



                if ((document.getElementById('yara-wb-path')?.value || '').trim() && yaraWbTargets.length) {



                    yaraWbTargets = [];



                    yaraWbRenderTargets();



                }



            });



            document.getElementById('yara-wb-path')?.addEventListener('keydown', (e) => {



                if (e.key === 'Enter') yaraWbTestPath(e.target.value || '');



            });



            document.getElementById('yara-wb-stop').addEventListener('click', yaraWbStop);



            document.getElementById('yara-wb-copy-md5').addEventListener('click', yaraWbCopyMd5s);



            document.getElementById('yara-wb-clear').addEventListener('click', yaraWbClear);



            yaraWbSetRunning(false);



            document.querySelectorAll('#yara-wb-det-tabs [data-dtab]').forEach(b => b.addEventListener('click', () => {



                if (yaraWbDetTab === b.dataset.dtab) return;



                yaraWbDetTab = b.dataset.dtab;



                yaraWbRenderDetPanel();



            }));



            yaraWbSetRunning(false);



            yaraWbSetStatus('Ready');



            yaraWbRenderTargets();
            yaraWbRenderDetPanel();
            yaraEditorSync();



        }



    }







    async function yaraWorkbenchValidate() {



        const box = document.getElementById('yara-wb-errors');



        box.innerHTML = '<div class="hd-alert info">Checking syntax...</div>';



        try {



            const res = await fetch('/api/yara/validate', {



                method: 'POST', headers: { 'Content-Type': 'application/json' },



                body: JSON.stringify({ source: document.getElementById('yara-wb-editor').value })



            });



            const d = await res.json();



            if (d.valid) {



                box.innerHTML = `<div class="hd-alert ok">Valid. Compiles with ${esc(yaraEngineLabel(d.engine))}.</div>`;



            } else {



                box.innerHTML = (d.errors || []).map(e => `<div class="yara-err-line" data-line="${e.line || 1}"><span class="material-symbols-outlined" aria-hidden="true">error</span> ${e.line ? `Line ${e.line}: ` : ''}${esc(e.message || 'error')}</div>`).join('')



                    + (d.engine === 'YARA-X' && d.classic_valid ? '<div style="font-size:0.8rem; color:var(--text-muted);">Note: the classic engine accepts this rule (fallback would cover it).</div>' : '');



                box.querySelectorAll('.yara-err-line').forEach(el => el.addEventListener('click', () => yaraEditorGoto(el.dataset.line)));



            }



        } catch (e) {



            box.innerHTML = `<div style="color:#ff6b6b; font-size:0.85rem;">Validation failed: ${esc(e.message)}</div>`;



        }



    }







    function yaraAiSource() {



        return document.getElementById('yara-wb-editor')?.value || '';



    }







    function yaraAiSetState(text) {



        const el = document.getElementById('yara-ai-state');



        if (el) el.textContent = text || 'Local analysis only';



    }







    function yaraAiRender(html) {



        const box = document.getElementById('yara-ai-output');



        if (box) box.innerHTML = html;



    }







    async function yaraAiPost(path, payload) {



        const requestId = ++yaraAiRequestSeq;



        const sourceAtStart = yaraAiSource();



        yaraAiSetState('Running...');



        try {



            const res = await fetch(path, {



                method: 'POST',



                headers: { 'Content-Type': 'application/json' },



                body: JSON.stringify(payload || {})



            });



            const d = await res.json().catch(() => ({}));



            if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);



            if (requestId !== yaraAiRequestSeq || sourceAtStart !== yaraAiSource()) {



                yaraAiSetState('Stale result ignored');



                return null;



            }



            yaraAiSetState(d.ai_error ? `Local analysis only. ${d.ai_error}` : 'Local analysis complete');
            window.MantisAIGate?.refresh();



            return d;



        } catch (e) {



            if (requestId !== yaraAiRequestSeq) return null;



            yaraAiSetState('Failed');



            yaraAiRender(`<div style="color:var(--danger);">Assistant failed: ${esc(e.message)}</div>`);



            window.MantisAIGate?.refresh();
            return null;



        }



    }







    function yaraAiSuggestionList(items) {



        return (items || []).map(x => `<li><b>${esc(x.severity || 'note')}</b>: ${esc(x.message || '')}</li>`).join('');



    }







    async function yaraAiExplain() {



        const d = await yaraAiPost('/api/ai/yara/explain', { source: yaraAiSource(), test_result: yaraWbLastResults || {} });



        if (!d) return;



        yaraAiRender(`



            <div style="color:var(--text-main); white-space:pre-wrap;">${esc(d.summary || '')}</div>



            ${(d.quality_suggestions || []).length ? `<ul>${yaraAiSuggestionList(d.quality_suggestions)}</ul>` : ''}



            <div class="ai-evidence-meta">Rule version: ${esc((d.rule_hash || '').slice(0, 16))} - ${esc(d.local_only ? 'local only' : '')}</div>



        `);



    }







    async function yaraAiAnalyzeError() {



        const d = await yaraAiPost('/api/ai/yara/analyze-error', { source: yaraAiSource() });



        if (!d) return;



        const rows = (d.findings || []).map(f => `



            <div style="margin-bottom:8px;">



                <div style="color:var(--text-main); font-weight:700;">${f.line ? `Line ${esc(String(f.line))}: ` : ''}${esc(f.message || '')}</div>



                <div>${esc(f.meaning || '')}</div>



                ${(f.nearby_lines || []).length ? `<pre>${esc((f.nearby_lines || []).map(l => `${l.line}: ${l.text}`).join('\n'))}</pre>` : ''}



            </div>



        `).join('');



        yaraAiRender(rows || '<div>No compiler errors detected. Run Check Syntax if needed.</div>');



    }







    function yaraAiRenderFix(d, title) {



        yaraAiWorkingSource = d.working_source || d.fixed_source || '';



        const diff = d.diff || '';



        const canApply = !!(yaraAiWorkingSource && yaraAiWorkingSource !== yaraAiSource());



        yaraAiRender(`



            <div style="color:var(--text-main); font-weight:800; margin-bottom:4px;">${esc(title)}</div>



            <div>${esc(d.stopped_reason || d.reason || '')}</div>



            ${d.compile_status ? `<div class="ai-evidence-meta">${esc(d.compile_status)} - iterations ${esc(String(d.iterations || 0))}/${esc(String(d.max_iterations || 0))}</div>` : ''}



            ${d.confidence ? `<div class="ai-evidence-meta">${esc(d.confidence)}${d.review_required ? ' - Review required' : ''}</div>` : ''}



            ${diff ? `<pre>${esc(diff)}</pre>` : '<div class="ai-agent-empty">No rule diff was produced.</div>'}



            ${canApply ? `<button type="button" id="yara-ai-apply" class="btn-primary"><span class="material-symbols-outlined" aria-hidden="true">check</span> Apply to Editor</button>` : ''}



            ${yaraAiUndoSource ? `<button type="button" id="yara-ai-undo" class="btn-secondary"><span class="material-symbols-outlined" aria-hidden="true">undo</span> Undo AI Changes</button>` : ''}



        `);



        document.getElementById('yara-ai-apply')?.addEventListener('click', yaraAiApplyWorkingCopy);



        document.getElementById('yara-ai-undo')?.addEventListener('click', yaraAiUndo);



    }







    async function yaraAiSuggestFix() {



        const d = await yaraAiPost('/api/ai/yara/suggest-fix', { source: yaraAiSource() });



        if (!d) return;



        yaraAiRenderFix(d, 'Suggested temporary fix');



    }







    async function yaraAiAutoFix() {



        const d = await yaraAiPost('/api/ai/yara/auto-fix', { source: yaraAiSource(), max_iterations: 5 });



        if (!d) return;



        yaraAiRenderFix(d, 'Validate & Auto-Fix result');



    }







    async function yaraAiAnalyzeTest() {



        if (!yaraWbLastResults) {



            yaraAiRender('<div>Run a local Workbench test first. Compile success alone is not match validation.</div>');



            return;



        }



        const d = await yaraAiPost('/api/ai/yara/analyze-test', { source: yaraAiSource(), test_result: yaraWbLastResults });



        if (!d) return;



        yaraAiRender(`



            <div style="color:var(--text-main); font-weight:800;">${esc(d.status || '')}</div>



            <div>${esc(String(d.matched_files || 0))}/${esc(String(d.tested_files || 0))} tested files matched.</div>



            ${(d.notes || []).map(n => `<div class="ai-evidence-meta">${esc(n)}</div>`).join('')}



            ${(d.quality_suggestions || []).length ? `<ul>${yaraAiSuggestionList(d.quality_suggestions)}</ul>` : ''}



        `);



    }







    function yaraAiApplyWorkingCopy() {



        if (!yaraAiWorkingSource) return;



        const ta = document.getElementById('yara-wb-editor');



        if (!ta) return;



        yaraAiUndoSource = ta.value || '';



        ta.value = yaraAiWorkingSource;



        yaraEditorSync();



        document.getElementById('yara-wb-errors').innerHTML = '';



        yaraWbLastResults = null;



        yaraWbRenderDetPanel();



        yaraAiSetState('Applied to editor, not saved');



        yaraAiRender(`<div style="color:var(--success);">AI working copy applied to the editor. Save is still manual.</div>



            <button type="button" id="yara-ai-undo" class="btn-secondary"><span class="material-symbols-outlined" aria-hidden="true">undo</span> Undo AI Changes</button>`);



        document.getElementById('yara-ai-undo')?.addEventListener('click', yaraAiUndo);



    }







    function yaraAiUndo() {



        if (!yaraAiUndoSource) return;



        const ta = document.getElementById('yara-wb-editor');



        if (!ta) return;



        ta.value = yaraAiUndoSource;



        yaraAiUndoSource = '';



        yaraAiWorkingSource = '';



        yaraEditorSync();



        yaraWbLastResults = null;



        yaraWbRenderDetPanel();



        yaraAiSetState('Undo complete');



        yaraAiRender('<div>AI-applied editor changes were reverted. Saved files were not modified.</div>');



    }







    // Save Rule: open the native Save-As picker so the user chooses where



    // the .yar file goes (File System Access API, Chromium + localhost).



    // Falls back to a classic download elsewhere. Never auto-saves silently.



    async function yaraWbDownloadRule() {



        const editor = document.getElementById('yara-wb-editor');



        const src = editor.value || '';



        if (!src.trim()) {



            showNotification('Editor is empty — nothing to save');



            return;



        }



        const nameInput = document.getElementById('yara-wb-filename');



        let filename = ((nameInput && nameInput.value) || '').trim() || 'untitled.yar';



        if (!/\.(yar|yara)$/i.test(filename)) filename += '.yar';



        if (nameInput) nameInput.value = filename;



        try {



            if (window.showSaveFilePicker) {



                const handle = await window.showSaveFilePicker({



                    suggestedName: filename,



                    types: [{ description: 'YARA rule files', accept: { 'text/plain': ['.yar', '.yara'] } }]



                });



                const writable = await handle.createWritable();



                await writable.write(src);



                await writable.close();



                showNotification(`Saved ${filename}`);



                return;



            }



        } catch (e) {



            if (e && e.name === 'AbortError') return; // user cancelled the picker



            // fall through to the download fallback below



        }



        const blob = new Blob([src], { type: 'text/plain;charset=utf-8' });



        const a = document.createElement('a');



        a.href = URL.createObjectURL(blob);



        a.download = filename;



        document.body.appendChild(a);



        a.click();



        setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);



        showNotification(`Saving ${filename} — choose a location`);



    }







    function yaraStatCard(label, value, color) {



        return `<div class="dash-stat-card"><div class="dash-stat-label">${esc(label)}</div><div class="dash-stat-value" style="${color ? `color:${color};` : ''}">${esc(String(value))}</div></div>`;



    }







    // ---------------- Workbench: targets, action bar, detection panel ----



    let yaraWbTargets = []; // [{name, file}] ad-hoc upload targets (memory only)



    let yaraWbLastResults = null; // {files, coverage, stats} for the panel



    let yaraWbDetTab = 'det';



    let yaraWbAbort = null;



    let yaraAiWorkingSource = '';



    let yaraAiUndoSource = '';



    let yaraAiRequestSeq = 0;







    function yaraWbSetStatus(text) {



        const el = document.getElementById('yara-wb-status');



        if (el) el.textContent = text || 'Ready';



    }







    function yaraWbSetRunning(running) {



        const ex = document.getElementById('yara-wb-execute');



        const stop = document.getElementById('yara-wb-stop');



        if (ex) ex.disabled = !!running;



        if (stop) stop.disabled = !running;



    }







    function yaraWbRenderTargets() {



        const box = document.getElementById('yara-wb-targets');



        if (!box) return;



        const pathInput = document.getElementById('yara-wb-path');



        const path = (pathInput?.value || '').trim();



        if (yaraWbTargets.length) {



            const bytes = yaraWbTargets.reduce((a, t) => a + (t.file.size || 0), 0);



            const mb = bytes < 1024 * 1024 ? `${Math.max(1, Math.round(bytes / 1024))} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`;



            const names = yaraWbTargets.slice(0, 3).map(t => t.name).join(', ');



            box.textContent = `${yaraWbTargets.length} file${yaraWbTargets.length === 1 ? '' : 's'} selected (${mb}): ${names}${yaraWbTargets.length > 3 ? ', …' : ''}`;



            return;



        }



        if (path) {



            box.textContent = `Server path: ${path} (scanned directly, nothing uploaded)`;



            return;



        }



        box.textContent = 'No test targets selected.';



    }







    function yaraWbAddTargetFiles(fileList) {



        const seen = new Set(yaraWbTargets.map(t => `${t.name}|${t.file.size || 0}`));



        [...(fileList || [])].forEach(f => {



            const name = f.webkitRelativePath || f.name || 'upload';



            const key = `${name}|${f.size || 0}`;



            if (!seen.has(key)) {



                seen.add(key);



                yaraWbTargets.push({ name, file: f });



            }



        });



        // Browser picks take precedence: clear any server path (single active source).



        const pathInput = document.getElementById('yara-wb-path');



        if (pathInput && yaraWbTargets.length) pathInput.value = '';



        yaraWbRenderTargets();



    }







    function yaraBeautifyRule() {



        const ta = document.getElementById('yara-wb-editor');



        if (!ta) return;



        const stash = [];



        const hold = (s) => { stash.push(s); return `\x00${stash.length - 1}\x00`; };



        let depth = 0, changed = false;



        const out = ta.value.split('\n').map(raw => {



            let line = raw.replace(/[ \t]+$/g, '');



            if (!line.trim()) return '';



            line = line.replace(/"(?:[^"\\\n]|\\.)*"/g, hold);



            ['==', '!=', '<=', '>=', '=~', '!~'].forEach(op => {



                line = line.split(op).join(hold(op));



            });



            line = line.replace(/\s*=\s*/g, ' = ');



            line = line.replace(/^(meta|strings|condition)\s*:/, '$1:');



            line = line.replace(/^(\s*rule\s+[A-Za-z_]\w*)\s*:\s*/, '$1 : ');



            line = line.replace(/\x00(\d+)\x00/g, (_, i) => stash[Number(i)]);



            const t = line.trim();



            if (/^\}/.test(t)) depth = Math.max(0, depth - 1);



            const indented = '  '.repeat(depth) + t;



            if (/\{\s*$/.test(t)) depth++;



            if (indented !== raw) changed = true;



            return indented;



        });



        ta.value = out.join('\n');



        yaraEditorSync();



        yaraWbSetStatus(changed ? 'Formatted' : 'Already formatted');



        showNotification(changed ? 'Rule formatted' : 'Rule already formatted');



    }







    function yaraWbNormalizeUpload(d) {



        return {



            files: d.files || [],
            engine: d.engine || '',



            coverage: d.string_coverage || [],



            stats: {



                total: d.total_files || 0, detected: d.detected || 0,



                undetected: d.undetected || 0, rate: d.detection_rate || 0,



                duration: d.scan_duration_s || 0, truncated: !!d.truncated,



            },



        };



    }







    function yaraWbRefreshCopyBtn() {



        const files = (yaraWbLastResults && yaraWbLastResults.files) || [];



        const hasMd5 = files.some(f => f.md5);



        const btn = document.getElementById('yara-wb-copy-md5');



        if (btn) btn.disabled = !hasMd5;



    }







    function yaraWbSetResults(model) {



        yaraWbLastResults = model;



        document.getElementById('yara-wb-det-tabs').style.display = model ? 'flex' : 'none';



        yaraWbRenderDetPanel();



        yaraWbRefreshCopyBtn();



    }







    function yaraWbDetTable(files, showRules) {



        if (!files.length) return '<div class="hd-empty"><p>Nothing in this view.</p></div>';



        const rows = files.slice(0, 500).map((f, i) => {



            const state = f.error ? `<span style="color:var(--danger); font-weight:700;" title="${esc(f.error)}">ERROR</span>`



                : f.timeout ? '<span style="color:#e3b341; font-weight:700;">TIMEOUT</span>'



                    : f.match ? '<span style="color:var(--success); font-weight:700;">MATCH</span>'



                        : '<span style="color:var(--text-muted);">NO MATCH</span>';



            return `<tr><td style="color:var(--text-muted);">${i + 1}</td>`



                + `<td style="font-family:var(--font-mono);">${esc(f.file || '')}</td>`



                + (showRules ? `<td style="font-size:0.78rem;" title="${esc((f.rules || []).join(', '))}">${esc((f.rules || []).map(r => window.MantisUtils.yaraDisplayName(r)).join(', '))}</td>` : '')



                + `<td style="font-family:var(--font-mono); font-size:0.72rem;">${esc(f.md5 || '—')}</td>`



                + `<td>${state}</td></tr>`;



        }).join('');



        return `<table class="yara-det-table"><thead><tr><th>#</th><th>FILENAME</th>${showRules ? '<th>RULES</th>' : ''}<th>MD5</th><th>STATE</th></tr></thead><tbody>${rows}</tbody></table>`



            + (files.length > 500 ? `<div style="color:var(--text-muted); font-size:0.78rem; padding:6px;">…showing first 500 of ${files.length}</div>` : '');



    }







    function yaraWbRenderDetPanel() {



        const body = document.getElementById('yara-wb-det-body');



        if (!body) return;



        const m = yaraWbLastResults;



        if (!m) {



            body.innerHTML = yaraEmpty('science', 'Ready to Test', 'Choose test targets, then select Run Test. Matches, strings, and offsets appear here.');



            return;



        }



        document.querySelectorAll('#yara-wb-det-tabs [data-dtab]').forEach(b => b.classList.toggle('active', b.dataset.dtab === yaraWbDetTab));



        const files = m.files || [];



        if (yaraWbDetTab === 'det') {



            body.innerHTML = yaraWbDetTable(files.filter(f => f.match), true);



        } else if (yaraWbDetTab === 'miss') {



            body.innerHTML = yaraWbDetTable(files.filter(f => !f.match), false);



        } else if (yaraWbDetTab === 'strings') {



            const cov = m.coverage || [];



            body.innerHTML = cov.length ? cov.map((c, i) => `<div class="vt-engine-row yara-cov-row" data-i="${i}" style="cursor:pointer;" title="Show samples and offsets">



                    <span style="font-family:var(--font-mono);">${esc(c.string)}</span>



                    <span>${c.files_matched}/${c.total_files} · ${c.coverage}%</span>



                </div><div class="yara-cov-detail" data-i="${i}" style="display:none; font-size:0.78rem; padding:6px 10px; background:rgba(0,0,0,0.25); border-radius:4px;">${(c.samples || []).map(s => `<div style="font-family:var(--font-mono); overflow-wrap:anywhere;">${esc(s.file)}: ${(s.offsets || []).map(o => '0x' + o.toString(16).toUpperCase()).join(', ')}</div>`).join('') || '<span style="color:var(--text-muted);">No matches</span>'}</div>`).join('')



                : '<div class="empty-state" style="min-height:80px;"><span class="material-symbols-outlined" aria-hidden="true">query_stats</span><p>No string matches recorded.</p></div>';



            body.querySelectorAll('.yara-cov-row').forEach(row => row.addEventListener('click', () => {



                const det = body.querySelector(`.yara-cov-detail[data-i="${row.dataset.i}"]`);



                if (det) det.style.display = det.style.display === 'none' ? 'block' : 'none';



            }));



        } else {



            const s = m.stats || {};



            let html = `<div class="dash-stat-row">`



                + yaraStatCard('Total files', s.total || 0)



                + yaraStatCard('Detected', s.detected || 0, 'var(--success)')



                + yaraStatCard('Undetected', s.undetected || 0, (s.undetected ? 'var(--danger)' : ''))



                + yaraStatCard('Detection rate', (s.rate || 0) + '%')



                + `</div>`;



            if (s.fp) {



                html += `<div class="dash-stat-row">`



                    + yaraStatCard('Negative files', s.fp.files || 0)



                    + yaraStatCard('False positives', s.fp.fps || 0, (s.fp.fps ? 'var(--danger)' : 'var(--success)'))



                    + yaraStatCard('FP rate', (s.fp.rate || 0) + '%')



                    + `</div>`;



            }



            html += `<div class="hd-muted">Duration: ${s.duration || 0}s · Engine: ${esc(yaraEngineLabel(m.engine))}${s.truncated ? ' · truncated (limits reached)' : ''}</div>`;



            body.innerHTML = html;



        }



    }







    async function yaraWbTestUploads(targets) {



        const controller = new AbortController();



        yaraWbAbort = controller;



        yaraWbSetRunning(true);



        yaraWbSetStatus(`Testing 0/${targets.length}…`);



        try {



            const fd = new FormData();



            fd.append('source', document.getElementById('yara-wb-editor').value);



            targets.forEach(t => fd.append('files', t.file, t.name.split('/').pop()));



            const res = await fetch('/api/yara/workbench/test-upload', { method: 'POST', body: fd, signal: controller.signal });



            const d = await res.json().catch(() => ({}));



            if (!res.ok) {



                const det = d.detail || `Upload test failed (HTTP ${res.status})`;



                const errs = (d.compile_errors || []).map(e => esc(e.message || '')).join('<br>');



                throw new Error(det + (errs ? ' — ' + errs : ''));



            }



            yaraWbSetResults(yaraWbNormalizeUpload(d));



            yaraWbSetStatus(`Done: ${d.detected || 0}/${d.total_files || 0} detected in ${d.scan_duration_s || 0}s`);



        } catch (e) {



            if (e && e.name === 'AbortError') {



                yaraWbSetStatus('Cancelled');



            } else {



                document.getElementById('yara-wb-det-body').innerHTML = `<div class="error-card"><span class="material-symbols-outlined" aria-hidden="true">error</span><div>${esc(e.message)}</div></div>`;



                document.getElementById('yara-wb-det-tabs').style.display = 'none';



                yaraWbSetStatus('Failed');



            }



        } finally {



            yaraWbAbort = null;



            yaraWbSetRunning(false);



        }



    }







    async function yaraWbTestPath(path) {



        path = (path || '').trim();



        if (!path) {



            showNotification('Enter a server file or folder path first');



            return;



        }



        if (yaraWbAbort) return;



        const controller = new AbortController();



        yaraWbAbort = controller;



        yaraWbSetRunning(true);



        yaraWbSetStatus(`Testing ${path}…`);



        try {



            const res = await fetch('/api/yara/workbench/test-path', {



                method: 'POST', headers: { 'Content-Type': 'application/json' },



                body: JSON.stringify({ source: document.getElementById('yara-wb-editor').value, path }),



                signal: controller.signal



            });



            const d = await res.json().catch(() => ({}));



            if (!res.ok) {



                const det = d.detail || `Path test failed (HTTP ${res.status})`;



                const errs = (d.compile_errors || []).map(e => esc(e.message || '')).join('<br>');



                throw new Error(det + (errs ? ' — ' + errs : ''));



            }



            yaraWbSetResults(yaraWbNormalizeUpload(d));



            yaraWbSetStatus(`Done: ${d.detected || 0}/${d.total_files || 0} detected in ${d.scan_duration_s || 0}s`);



        } catch (e) {



            if (e && e.name === 'AbortError') {



                yaraWbSetStatus('Cancelled');



            } else {



                document.getElementById('yara-wb-det-body').innerHTML = `<div class="error-card"><span class="material-symbols-outlined" aria-hidden="true">error</span><div>${esc(e.message)}</div></div>`;



                document.getElementById('yara-wb-det-tabs').style.display = 'none';



                yaraWbSetStatus('Failed');



            }



        } finally {



            yaraWbAbort = null;



            yaraWbSetRunning(false);



        }



    }







    async function yaraWbExecute() {



        if (yaraWbAbort) return;



        if (yaraWbTargets.length) {



            await yaraWbTestUploads(yaraWbTargets);



            return;



        }



        const path = document.getElementById('yara-wb-path')?.value || '';



        if (path.trim()) {



            await yaraWbTestPath(path);



            return;



        }



        showNotification('Choose test targets first: select files or a folder, or enter a server path');



    }







    function yaraWbStop() {



        if (yaraWbAbort) {



            yaraWbAbort.abort();



            yaraWbSetStatus('Cancelling…');



        }



    }







    function yaraWbCopyMd5s() {



        const files = (yaraWbLastResults && yaraWbLastResults.files) || [];



        const md5s = [...new Set(files.map(f => f.md5).filter(Boolean))];



        if (!md5s.length) {



            showNotification('No MD5s in the current results');



            return;



        }



        const done = () => showNotification(`Copied ${md5s.length} MD5${md5s.length === 1 ? '' : 's'}`);



        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(md5s.join('\n')).then(done).catch(() => showNotification(md5s.join('\n')));



        else showNotification(md5s.join('\n'));



    }







    function yaraWbClear() {



        yaraWbLastResults = null;



        yaraWbDetTab = 'det';



        document.getElementById('yara-wb-det-tabs').style.display = 'none';



        yaraWbRenderDetPanel();



        yaraWbRefreshCopyBtn();



        yaraWbSetStatus('Ready');



    }







    // ---------------- Telegram Intelligence (native MANTIS capability) ----------------



    let tgBound = false;



    let tgView = 'tg-invest';
    let tgToolkitSubtab = 'tg-invest';
    let tgDumpDataLoaded = false;



    let tgInvId = '';



    let tgMsgOffset = 0;
    let tgMsgRequest = 0;
    let tgMsgBusy = false;



    const TG_MSG_PAGE = 100;



    let tgStreamFilter = 'all';







    // --- Telegram Channel Monitoring & Threat Intel ---



    let tgMonActiveTab = 'live-feed';
    let tgMonitorAuthenticated = false;







    const TG_CATEGORIES = {
        threat_actor_public: 'Threat Actor',
        hacktivism: 'Hacktivism',
        ransomware_leaks: 'Ransomware Leaks',
        stealer_logs: 'Stealer Logs',
        malware_distribution: 'Malware Distribution',
        cti_research: 'CTI Research',
    };
    const TG_TARGET_TYPES = { domain: 'Domain', email_domain: 'Email domain', keyword: 'Keyword' };
    const tgLabel = (value) => String(value || '').replace(/_+/g, ' ').trim().replace(/\b[a-z]/g, c => c.toUpperCase());
    const tgCategoryLabel = (value) => TG_CATEGORIES[value] || tgLabel(value) || 'Uncategorized';
    const tgCategoryBadge = (value) => `<span class="sigma-badge status">${esc(tgCategoryLabel(value))}</span>`;
    const tgIcon = (name) => `<span class="material-symbols-outlined" aria-hidden="true">${name}</span>`;
    const tgEmpty = (icon, title, text) => `<div class="hd-empty">${tgIcon(icon)}<h3>${title}</h3><p>${text}</p></div>`;
    const tgLoading = (text) => `<div class="hd-empty"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span><p>${text}</p></div>`;
    const tgFailed = (what, error) => `<div class="hd-alert error" role="alert">${what}: ${esc(error.message)}</div>`;
    const tgTable = (heads, rows) => `<div class="hd-table-wrap"><table class="hd-table"><thead><tr>${heads.map(h => `<th scope="col">${h || '<span class="ir-sr-only">Actions</span>'}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;

    // Timestamps are stored in UTC; some have no zone suffix.
    function tgDate(value, withTime = true) {
        const raw = String(value || '').trim();
        if (!raw) return '';
        const iso = raw.replace(' ', 'T');
        const date = new Date(/T.*(Z|[+-]\d{2}:?\d{2})$/i.test(iso) || !iso.includes('T') ? iso : `${iso}Z`);
        if (Number.isNaN(date.getTime())) return raw;
        return date.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', ...(withTime ? { hour: '2-digit', minute: '2-digit' } : {}) });
    }

    // Decodes entities such as &amp; to plain text. A textarea never runs or renders markup.
    function tgDecode(value) {
        let text = String(value || '');
        const box = document.createElement('textarea');
        for (let i = 0; i < 2 && /&(#\d+|#x[\da-f]+|[a-z][\da-z]+);/i.test(text); i += 1) {
            box.innerHTML = text.replace(/</g, '&lt;');
            text = box.value;
        }
        return text;
    }

    async function tgLoadMonitorStats() {
        try {
            const res = await fetch('/api/tg/monitor/stats');
            const d = await res.json();
            if (!res.ok) return;
            const show = (id, value) => { document.getElementById(id).textContent = Number(value || 0).toLocaleString(); };
            show('tg-stat-channels', d.monitored_channels);
            show('tg-stat-messages', d.total_messages);
            show('tg-stat-alerts', d.alert_matches);
            document.getElementById('tg-stat-alerts').classList.toggle('tgm-alerting', Number(d.alert_matches) > 0);
        } catch (e) {
            console.error('Stats error:', e);
        }
    }

    async function tgLoadMonitoredChannels() {
        const box = document.getElementById('tg-channels-list');
        if (!box) return;
        if (!box.children.length) box.innerHTML = tgLoading('Loading monitored channels...');
        try {
            const res = await fetch('/api/tg/monitor/channels');
            const d = await res.json();
            if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);
            if (!d || !d.length) {
                box.innerHTML = tgEmpty('checklist', 'No channels monitored yet', 'Add a channel above to start collecting its messages.');
                return;
            }
            const isAdmin = window.MantisAuth?.isAdmin ? window.MantisAuth.isAdmin() : true;
            box.innerHTML = tgTable(['Channel', 'Category', 'Sync Status', 'Messages', 'Last synced', 'Added', ''], d.map(c => {
                const name = tgDecode(c.title || c.username);
                const st = c.sync_status || (c.last_fetched_at ? 'ok' : 'never');
                const stLabel = { ok: 'Synced', empty: 'Empty', error: 'Sync error', rate_limited: 'Rate limited', disabled: 'Disabled', incomplete: 'Incomplete', never: 'Not synced' }[st] || st;
                const stCls = (st === 'error' || st === 'rate_limited') ? 'high' : (st === 'ok' ? 'valid' : 'status');
                const errNote = c.last_error ? `<div class="hd-muted" style="font-size:.74rem;max-width:220px;" title="${esc(c.last_error)}">${esc(c.last_error.slice(0, 90))}</div>` : '';
                return `<tr>
                    <td><strong>${esc(name)}</strong>${c.username && c.username !== name ? `<span class="hd-clip hd-mono">${esc(c.username)}</span>` : ''}</td>
                    <td>${tgCategoryBadge(c.category)}</td>
                    <td><span class="sigma-badge ${stCls}">${esc(stLabel)}</span>${errNote}</td>
                    <td>${Number(c.total_messages || 0).toLocaleString()}</td>
                    <td>${esc(tgDate(c.last_fetched_at) || 'Not synced yet')}${c.last_attempt_at && c.last_attempt_at !== c.last_fetched_at ? `<div class="hd-muted" style="font-size:.72rem;">Attempted ${esc(tgDate(c.last_attempt_at))}</div>` : ''}</td>
                    <td>${esc(tgDate(c.created_at, false))}</td>
                    <td><div class="sgm-row-actions">
                        ${isAdmin ? `<button type="button" class="sigma-btn-secondary tg-sync-chan-btn" data-id="${esc(c.id)}" data-username="${esc(c.username)}">${tgIcon('refresh')} Sync History</button>
                        <button type="button" class="sgm-icon-btn danger tg-del-chan-btn" data-id="${esc(c.id)}" title="Remove channel" aria-label="Remove ${esc(name)}">${tgIcon('delete')}</button>` : '<span class="hd-muted" style="font-size:.75rem;">Admin only</span>'}</div></td></tr>`;
            }));
            box.querySelectorAll('.tg-del-chan-btn').forEach(b => b.addEventListener('click', () => tgDeleteMonitoredChannel(b.dataset.id)));
            box.querySelectorAll('.tg-sync-chan-btn').forEach(b => b.addEventListener('click', () => tgSyncMonitoredChannel(b.dataset.id, b.dataset.username)));
        } catch (e) {
            box.innerHTML = tgFailed('Channels could not be loaded', e);
        }
    }

    async function tgAddMonitoredChannel() {



        const username = (document.getElementById('tg-add-chan-input')?.value || '').trim();



        const category = document.getElementById('tg-add-chan-cat')?.value || 'threat_actor_public';



        if (!username) return showNotification('Enter channel username or link');



        try {



            const res = await fetch('/api/tg/monitor/channels', {



                method: 'POST', headers: { 'Content-Type': 'application/json' },



                body: JSON.stringify({ username, category })



            });



            const d = await res.json();



            if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);



            showNotification(`Channel ${username} added to watchlist!`);



            document.getElementById('tg-add-chan-input').value = '';



            tgLoadMonitoredChannels();



            tgLoadMonitorStats();



            if (d.channel) {



                // Auto-sync new channel so it populates immediately



                tgSyncMonitoredChannel(d.channel.id, d.channel.username);



            }



        } catch (e) {



            showNotification(`Failed to add channel: ${e.message}`);



        }



    }







    async function tgDeleteMonitoredChannel(cid) {



        if (!await window.mantisConfirm({ title: 'Remove Channel', message: 'Stop monitoring this channel?', danger: true })) return;



        try {



            const res = await fetch(`/api/tg/monitor/channels/${encodeURIComponent(cid)}`, { method: 'DELETE' });



            const data = await res.json().catch(() => ({}));



            if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);



            showNotification('Channel removed.');



            tgLoadMonitoredChannels();



            tgLoadMonitorStats();



        } catch (e) {



            showNotification(`Delete failed: ${e.message}`);



        }



    }







    async function tgSyncMonitoredChannel(cid, username) {



        const btn = document.querySelector(`.tg-sync-chan-btn[data-id="${CSS.escape(cid)}"]`);



        if (btn) { btn.disabled = true; btn.innerHTML = '<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Syncing...'; }



        try {



            const res = await fetch('/api/tg/mtproto/sync-history', {



                method: 'POST', headers: { 'Content-Type': 'application/json' },



                body: JSON.stringify({ channel_id: cid, channel_username: username, limit: 50 })



            });



            const d = await res.json();



            if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);



            showNotification(`Synced ${d.synced_messages || 0} msgs, ${d.new_exposures || 0} exposures found.`);



            tgLoadMonitoredChannels();



            tgLoadLiveFeed();



            tgLoadMonitorStats();



        } catch (e) {



            showNotification(`Sync failed: ${e.message}`);



        } finally {



            if (btn) { btn.disabled = false; btn.innerHTML = '<span class="material-symbols-outlined" aria-hidden="true">refresh</span> Sync History'; }



        }



    }







    let tgIsSyncingAll = false;



    async function tgSyncAllChannels() {



        if (tgIsSyncingAll) return;



        tgIsSyncingAll = true;



        const btn = document.getElementById('tg-feed-refresh');



        if (btn) { btn.innerHTML = '<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Syncing...'; }



        try {



            const res = await fetch('/api/tg/monitor/channels');



            const chans = await res.json();



            if (!res.ok) throw new Error(chans.detail || `HTTP ${res.status}`);



            let failed = 0;



            if (chans && chans.length) {



                for (const c of chans) {



                    try {



                        const syncRes = await fetch('/api/tg/mtproto/sync-history', {



                            method: 'POST', headers: { 'Content-Type': 'application/json' },



                            body: JSON.stringify({ channel_id: c.id, channel_username: c.username, limit: 20 })



                        });



                        if (!syncRes.ok) failed += 1;



                    } catch (e) { failed += 1; }



                }



            }



            if (failed) showNotification(`${failed} channel sync${failed === 1 ? '' : 's'} failed. Check authentication and channel access.`);



        } catch (e) {



            console.error('Failed to sync all channels:', e);



        } finally {



            if (btn) { btn.innerHTML = '<span class="material-symbols-outlined" aria-hidden="true">refresh</span> Refresh Feed'; }



            tgIsSyncingAll = false;



        }



    }







    let tgLiveFeedState = { page: 1, pageSize: 20 };
    let tgLiveFeedRequest = 0;
    let tgFeedViewMode = localStorage.getItem('tg_feed_view_mode') || 'card';

    function setTgFeedViewMode(mode) {
        tgFeedViewMode = mode === 'list' ? 'list' : 'card';
        try { localStorage.setItem('tg_feed_view_mode', tgFeedViewMode); } catch (e) { }
        document.getElementById('tg-live-feed-list')?.classList.toggle('tgm-list', tgFeedViewMode === 'list');
        for (const view of ['card', 'list']) {
            const btn = document.getElementById(`tg-feed-view-${view}`);
            btn?.classList.toggle('active', tgFeedViewMode === view);
            btn?.setAttribute('aria-pressed', String(tgFeedViewMode === view));
        }
        tgMarkLongMessages();
    }
    window.setTgFeedViewMode = setTgFeedViewMode;

    /** Message text as safe HTML: decoded, escaped, with links shown as their domain. */
    function formatTgText(rawText) {
        const text = tgDecode(rawText)
            .replace(/[\u27A1\uFE0F]|👉|🔗/gu, '')
            .replace(/[ \t]+\n/g, '\n')
            .replace(/\n{3,}/g, '\n\n')
            .trim();
        const plain = (part) => escapeHtml(part).replace(/(^|[\s(])(#[\p{L}\p{N}_]+)/gu, '$1<span class="tgm-hashtag">$2</span>');
        let html = '';
        let last = 0;
        for (const match of text.matchAll(/https?:\/\/[^\s<>"'`]+/gi)) {
            const url = match[0].replace(/[.,;:!?*_\])}]+$/, '');
            let host = '';
            try { host = new URL(url).hostname.replace(/^www\./, ''); } catch (e) { continue; }
            html += plain(text.slice(last, match.index));
            html += `<a class="tgm-link" href="${escapeHtml(url)}" title="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(host)}${tgIcon('open_in_new')}</a>`;
            last = match.index + url.length;
        }
        return html + plain(text.slice(last));
    }

    // Offers "Show more" only on messages that are actually cut off.
    function tgMarkLongMessages() {
        document.querySelectorAll('#tg-live-feed-list .tgm-text:not(.expanded)').forEach(body => {
            if (body.clientHeight) body.nextElementSibling.hidden = body.scrollHeight <= body.clientHeight + 2;
        });
    }

    async function tgLoadLiveFeed(targetPage) {
        if (typeof targetPage === 'number') tgLiveFeedState.page = targetPage;
        const list = document.getElementById('tg-live-feed-list');
        const pager = document.getElementById('tg-live-feed-pagination');
        const cat = document.getElementById('tg-feed-cat-filter')?.value || '';
        const q = (document.getElementById('tg-feed-search')?.value || '').trim();
        const chanId = document.getElementById('tg-feed-channel-filter')?.value || '';
        if (!list) return;
        const request = ++tgLiveFeedRequest;
        if (!list.children.length) list.innerHTML = tgLoading('Loading messages...');
        try {
            const params = new URLSearchParams({
                page: String(tgLiveFeedState.page),
                page_size: String(tgLiveFeedState.pageSize),
                category: cat,
            });
            if (document.getElementById('tg-feed-targets')?.checked) params.set('targets_only', 'true');
            if (q) params.set('q', q);
            if (chanId) params.set('channel_id', chanId);
            const res = await fetch(`/api/tg/monitor/live-feed?${params}`);
            const data = await res.json();
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            if (request !== tgLiveFeedRequest) return;
            const messages = data.messages || [];
            const open = new Set([...list.querySelectorAll('.tgm-text.expanded')].map(el => el.closest('[data-message]').dataset.message));
            list.innerHTML = messages.map((m, idx) => {
                const name = tgDecode(m.channel_title || m.channel_username).replace(/[\u27A1\uFE0F]/gu, '').trim() || 'Channel';
                const expanded = open.has(String(m.id));
                const fwdHtml = m.forwarded_from ? `<div class="hd-muted" style="font-size:.76rem;">Forwarded from <strong>${esc(m.forwarded_from)}</strong>${m.forward_date ? ` (${esc(tgDate(m.forward_date))})` : ''}</div>` : '';
                const timeMeta = [
                    `Published ${esc(tgDate(m.timestamp) || 'Unknown')}`,
                    m.edited_at ? `Edited ${esc(tgDate(m.edited_at))}` : '',
                    m.collected_at ? `Collected ${esc(tgDate(m.collected_at))}` : '',
                ].filter(Boolean).join(' · ');
                return `<article class="sigma-rule-card tgm-card" data-message="${esc(String(m.id))}">
                    <div class="sigma-card-top"><h4 class="sigma-rule-card-title">${esc(name)}</h4>${tgCategoryBadge(m.channel_category)}</div>
                    <time class="tgm-time" datetime="${esc(m.timestamp || '')}">${timeMeta}</time>
                    ${fwdHtml}
                    <div class="tgm-text ${expanded ? 'expanded' : ''}">${formatTgText(m.text) || '<span class="hd-muted">No text in this message</span>'}</div>
                    <button type="button" class="tgm-more" ${expanded ? '' : 'hidden'}>${expanded ? 'Show less' : 'Show more'}</button>
                    ${m.matched_targets?.length ? `<div class="mantis-chips">${m.matched_targets.map(t => `<span class="mantis-chip" title="Matches your target">${tgIcon('track_changes')} ${esc(typeof t === 'string' ? t : t.value)}</span>`).join('')}</div>` : ''}
                    ${m.file_name ? `<div class="tgm-file">${tgIcon('attach_file')} <span class="hd-mono">${esc(m.file_name)}</span> <span>${tgFileSize(m.file_size)}</span></div>` : ''}
                    <div class="sigma-card-footer" style="margin-top:8px;">
                        <span class="hd-muted" style="font-size:.74rem;">Source-reported social observation (unverified)</span>
                        <button type="button" class="sigma-btn-secondary hd-small tg-msg-case-btn" data-tg-idx="${idx}">${tgIcon('add')} Add to Case</button>
                    </div>
                </article>`;
            }).join('') || (cat || q || chanId
                ? tgEmpty('search', 'No matching stored messages', 'Adjust your search or filter criteria.')
                : tgEmpty('cell_tower', 'No messages yet', 'Add a channel in the Channels tab to start collecting messages.'));
            list.querySelectorAll('.tg-msg-case-btn').forEach(btn => {
                btn.addEventListener('click', () => {
                    const m = messages[Number(btn.dataset.tgIdx)];
                    if (!m || !window.CaseTools) return;
                    const chanName = tgDecode(m.channel_title || m.channel_username) || m.channel_id;
                    window.CaseTools.addToCase({
                        title: 'Add Telegram observation to case',
                        open: 'evidence',
                        items: [window.CaseTools.evidenceItem({
                            kind: 'observation',
                            title: `Telegram ${chanName} #${m.message_id || m.id}`,
                            source: `Telegram Channel (${m.channel_username || chanName})`,
                            record_id: `tg:${m.channel_id}:${m.message_id || m.id}`,
                            published_at: m.timestamp || '',
                            collected_at: m.collected_at || new Date().toISOString(),
                            snapshot: {
                                evidence_type: 'telegram_channel_observation',
                                channel_id: m.channel_id,
                                channel_username: m.channel_username || '',
                                message_id: m.message_id || m.id,
                                published_at: m.timestamp || '',
                                edited_at: m.edited_at || '',
                                collected_at: m.collected_at || '',
                                forwarded_from: m.forwarded_from || '',
                                forward_date: m.forward_date || '',
                                redacted_text: String(m.text || '').slice(0, 4000),
                                matched_targets: m.matched_targets || [],
                                verification: 'unverified_social_claim — source-reported Telegram message; not independently verified.',
                            }
                        })]
                    });
                });
            });
            setTgFeedViewMode(tgFeedViewMode);
            window.renderPager(pager, {
                page: tgLiveFeedState.page, pageSize: tgLiveFeedState.pageSize, total: Number(data.pagination?.total || 0), noun: 'messages',
                onGo: page => { tgLoadLiveFeed(page).then(() => document.getElementById('tg-subtab-live-feed').scrollIntoView({ block: 'start' })); },
            });
        } catch (e) {
            if (request !== tgLiveFeedRequest) return;
            list.innerHTML = tgFailed('Messages could not be loaded', e);
            if (pager) pager.style.display = 'none';
        }
    }
    window.tgLoadLiveFeed = tgLoadLiveFeed;

    function tgFileSize(bytes) {
        const n = Number(bytes || 0);
        if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
        return n >= 1024 ? `${Math.round(n / 1024)} KB` : `${n} bytes`;
    }

    async function tgLoadTargets() {
        const box = document.getElementById('tg-targets-list');
        if (!box) return;
        try {
            const res = await fetch('/api/tg/monitor/targets');
            const targets = await res.json();
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            if (!targets || !targets.length) {
                box.innerHTML = tgEmpty('track_changes', 'No targets yet', 'Add your organization domain to mark messages that mention it.');
                return;
            }
            box.innerHTML = tgTable(['Target', 'Type', 'Description', 'Added', ''], targets.map(t => `<tr>
                <td><strong>${esc(t.value)}</strong></td>
                <td>${esc(TG_TARGET_TYPES[t.target_type] || tgLabel(t.target_type))}</td>
                <td>${esc(t.description || '—')}</td>
                <td>${esc(tgDate(t.created_at, false))}</td>
                <td><div class="sgm-row-actions"><button type="button" class="sgm-icon-btn danger tg-del-target-btn" data-id="${esc(String(t.id))}" data-value="${esc(t.value)}" title="Remove target" aria-label="Remove ${esc(t.value)}">${tgIcon('delete')}</button></div></td></tr>`));
            box.querySelectorAll('.tg-del-target-btn').forEach(b => b.addEventListener('click', async () => {
                if (!await window.mantisConfirm({ title: 'Remove Target', message: `Stop alerting on ${b.dataset.value}?`, danger: true })) return;
                try {
                    const response = await fetch(`/api/tg/monitor/targets/${encodeURIComponent(b.dataset.id)}`, { method: 'DELETE' });
                    const data = await response.json().catch(() => ({}));
                    if (!response.ok) throw new Error(data.detail || `HTTP ${response.status}`);
                    showNotification('Target removed.');
                    tgLoadTargets();
                    tgLoadMonitorStats();
                } catch (err) {
                    showNotification(`The target could not be removed: ${err.message}`);
                }
            }));
        } catch (e) {
            box.innerHTML = tgFailed('Targets could not be loaded', e);
        }
    }

    async function tgAddTargetAsset() {



        const val = (document.getElementById('tg-target-val')?.value || '').trim();



        const type = document.getElementById('tg-target-type')?.value || 'domain';



        if (!val) return showNotification('Enter target asset value');



        try {



            const res = await fetch('/api/tg/monitor/targets', {



                method: 'POST', headers: { 'Content-Type': 'application/json' },



                body: JSON.stringify({ value: val, target_type: type })



            });



            const d = await res.json();



            if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);



            showNotification(`Target asset ${val} registered for alerts!`);



            document.getElementById('tg-target-val').value = '';



            tgLoadTargets();



            tgLoadMonitorStats();



        } catch (e) {



            showNotification(`Failed to add target: ${e.message}`);



        }



    }







    async function tgDiscoverChannelRecommendations() {
        const username = (document.getElementById('tg-disc-chan-input')?.value || '').trim();
        const resBox = document.getElementById('tg-discovery-results');
        if (!username || !resBox) return showNotification('Enter channel username');
        resBox.innerHTML = tgLoading('Asking Telegram for related channels...');
        try {
            const res = await fetch('/api/tg/mtproto/recommendations', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username })
            });
            const d = await res.json();
            if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);
            if (!d.recommendations || !d.recommendations.length) {
                resBox.innerHTML = tgEmpty('explore', 'No related channels', 'Telegram returned no recommendations for this channel.');
                return;
            }
            resBox.innerHTML = `<p class="hd-muted">${Number(d.total || d.recommendations.length).toLocaleString()} related channels</p>
                <div class="sigma-rules-grid hd-even-grid hd-grid-4">${d.recommendations.map(r => `<article class="sigma-rule-card tgm-card">
                    <h4 class="sigma-rule-card-title">${esc(tgDecode(r.title || r.username) || 'Channel')}</h4>
                    <div class="hd-muted">${r.username ? `<span class="hd-mono">@${esc(r.username)}</span> · ` : ''}${Number(r.participants_count || 0).toLocaleString()} participants</div>
                    <div class="tgm-card-end">${r.username
                        ? `<button type="button" class="sigma-btn-secondary tg-quick-add-rec" data-user="${esc(r.username)}">${tgIcon('add')} Add to Channels</button>`
                        : '<span class="hd-muted">Private channel. It cannot be added by username.</span>'}</div></article>`).join('')}</div>`;
            resBox.querySelectorAll('.tg-quick-add-rec').forEach(b => b.addEventListener('click', () => {
                document.querySelector('#tg-channel-mon-section [data-tgtab="channels"]')?.click();
                const input = document.getElementById('tg-add-chan-input');
                input.value = b.dataset.user;
                input.focus();
            }));
        } catch (e) {
            resBox.innerHTML = tgFailed('Related channels could not be loaded', e);
        }
    }

    const tgMask = (value) => {



        return String(value || '');



    };







    const tgStateBadge = (state) => {
        const s = String(state || 'idle').toLowerCase();
        const styles = {
            running: { color: 'var(--success)', label: 'RUNNING' },
            completed: { color: 'var(--success)', label: 'COMPLETED' },
            limit_reached: { color: 'var(--accent)', label: 'LIMIT REACHED' },
            partial: { color: '#f59e0b', label: 'PARTIAL' },
            cancelled: { color: 'var(--text-muted)', label: 'CANCELLED' },
            paused: { color: 'var(--accent)', label: 'PAUSED' },
            stopped: { color: 'var(--text-muted)', label: 'STOPPED' },
            idle: { color: 'var(--text-muted)', label: 'IDLE' },
            error: { color: 'var(--danger)', label: 'FAILED' },
        };
        const cfg = styles[s] || { color: 'var(--text-muted)', label: s.toUpperCase() };
        return `<span style="font-size:0.72rem; font-weight:700; color:${cfg.color};">${esc(cfg.label)}</span>`;
    };







    async function tgLoadBots() {



        const list = document.getElementById('tg-bots');

        if (list && list.innerHTML.trim() === '') {

            list.innerHTML = '<div style="color:var(--text-muted); padding:24px; text-align:center;"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Loading Telegram bots...</div>';

        }



        try {



            const res = await fetch('/api/tg/bots');



            const d = await res.json();



            if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);



            tgRenderBots(d.bots || []);



            const anyRunning = (d.bots || []).some(b => b.job_running);



            const banner = document.getElementById('tg-active-banner');



            if (banner) banner.style.display = anyRunning ? '' : 'none';



        } catch (e) {



            showNotification(`Could not load bots: ${e.message}`);



        }



    }







    let _tgLastBots = [];

    function tgRenderBots(bots) {



        const box = document.getElementById('tg-bots');



        bots = bots || [];
        _tgLastBots = bots;



        // bot filter for the explorer



        const msgSel = document.getElementById('tg-msg-bot');



        const mcur = msgSel.value;



        msgSel.innerHTML = '<option value="">All bots</option>' + bots.map(b => `<option value="${esc(b.id)}">${esc(b.username ? '@' + b.username : (b.display_name || b.chat_id || b.id.slice(-6)))}</option>`).join('');



        if ([...msgSel.options].some(o => o.value === mcur)) msgSel.value = mcur;



        if (!bots.length) {



            box.innerHTML = `<div class="empty-state" style="grid-column: 1 / -1;"><span class="material-symbols-outlined" aria-hidden="true">smart_toy</span><p>No bots configured yet. Add a bot above to get started.</p></div>`;



            return;



        }



        box.innerHTML = '';



        bots.forEach(b => {



            const card = document.createElement('div');



            card.className = 'tg-bot-card';



            const running = !!b.job_running;



            const stateColor = running ? 'var(--success)' : (b.state === 'error' ? 'var(--danger)' : 'var(--text-muted)');



            const showProgress = (running && b.dump_total === -1) || b.dump_total > 0;



            const isNative = (b.transport || 'native') === 'native';
            const cardTitle = b.username ? '@' + b.username : (b.display_name || b.bot_id || 'Unverified bot');
            const cardSubtitle = b.token_masked || '';
            const noticeIsError = b.state === 'error';
            const noticeStyle = noticeIsError
                ? 'color:var(--danger); background:rgba(220,53,69,0.1);'
                : 'color:var(--accent); background:rgba(255,204,0,0.08);';
            const noticeIcon = noticeIsError ? 'warning' : 'info';

            card.innerHTML = `

                <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px;">

                    <div style="display:flex; flex-direction:column; gap:2px; min-width:0;">

                        <span style="font-weight:700; font-size:1rem; color:var(--text-main); overflow-wrap:anywhere;">${esc(cardTitle)}</span>

                        <span style="font-family:var(--font-mono); font-size:0.7rem; color:var(--text-muted); overflow-wrap:anywhere; word-break:break-all;">${esc(cardSubtitle)}</span>

                    </div>

                    <div style="display:flex; gap:6px; align-items:center; flex-shrink:0;">

                        ${tgStateBadge(running ? 'running' : b.state)}

                        ${running ? '<span style="font-size:0.68rem; color:var(--success); font-weight:700; letter-spacing:0.5px;"><span class="material-symbols-outlined ms-xs" aria-hidden="true">sensors</span> LIVE</span>' : ''}

                    </div>

                </div>

                <div style="display:grid; grid-template-columns:1fr 1fr; gap:4px 12px; font-size:0.75rem;">

                    <div style="color:var(--text-muted);">Operator Chat ID: <b style="color:var(--text-main); font-family:var(--font-mono);">${esc(b.chat_id || '—')}</b></div>

                    <div style="color:var(--text-muted);">Destination Chat: <b style="color:var(--text-main); font-family:var(--font-mono);">${esc(b.dest_chat_id || (isNative ? 'Auto (MTProto)' : '—'))}</b></div>

                    <div style="color:var(--text-muted);">Mode: <b style="color:var(--text-main);">${esc(b.mode === 'live' ? 'Live' : 'Full')} / ${esc(isNative ? 'Mode A (Automatic)' : 'Mode B (Manual)')}</b></div>

                    <div style="color:var(--text-muted);">Token State: <b style="color:${(b.token_state === 'validated' || b.token_state === 'live') ? 'var(--success)' : (b.token_state === 'invalid' ? 'var(--danger)' : 'var(--text-muted)')}">${esc(b.token_state || 'not-validated')}</b></div>

                    <div style="color:var(--text-muted); grid-column:1/-1;">Messages: <b style="color:var(--text-main);">${esc(String(b.total_messages || 0))}</b>${b.max_messages ? ` <span style="color:var(--text-muted);">(max ${esc(String(b.max_messages))})</span>` : ''}</div>

                    ${b.first_message_at ? `<div style="color:var(--text-muted); grid-column:1/-1;">First: ${esc(b.first_message_at.slice(0, 16).replace('T', ' '))} · Latest: ${esc((b.latest_message_at || '').slice(0, 16).replace('T', ' '))}</div>` : ''}

                </div>

                ${showProgress ? `

                <div>
                    ${MantisUtils.progressHtml({ percent: b.dump_total > 0 ? (b.dump_done || 0) / b.dump_total * 100 : null, state: running ? 'running' : b.state === 'error' ? 'failed' : (b.dump_done || 0) >= b.dump_total ? 'completed' : 'cancelled', label: running ? 'Collecting messages' : '', detail: `${Number(b.dump_done || 0).toLocaleString()}${b.dump_total > 0 ? ` of ${Number(b.dump_total).toLocaleString()}` : ''} messages forwarded` })}
                    ${(b.failed_ids || []).length ? `<div style="color:var(--danger); margin-top:3px;"><span class="material-symbols-outlined" aria-hidden="true">error</span> ${esc(String(b.failed_ids.length))} message IDs failed to forward</div>` : ''}

                </div>` : ''}

                ${b.last_error ? `<div style="font-size:0.72rem; ${noticeStyle} padding:6px 8px; border-radius:4px; display:flex; align-items:flex-start; gap:6px;"><span class="material-symbols-outlined" style="font-size:15px;" aria-hidden="true">${noticeIcon}</span><span>${esc(b.last_error)}</span></div>` : ''}



                <div class="tg-card-actions">



                    <button class="btn-secondary tg-icon-btn" data-tg-bot-action="validate" data-bot-id="${esc(b.id)}" title="ACTIVE: getMe - confirms bot token is live"><span class="material-symbols-outlined" aria-hidden="true">check_circle</span> Validate</button>

                    ${running

                    ? `<button class="btn-secondary tg-icon-btn" data-tg-bot-action="pause" data-bot-id="${esc(b.id)}"><span class="material-symbols-outlined" aria-hidden="true">pause</span> Pause</button>

                           <button class="btn-secondary tg-icon-btn" data-tg-bot-action="stop" data-bot-id="${esc(b.id)}"><span class="material-symbols-outlined" aria-hidden="true">stop</span> Stop</button>`

                    : `<button class="btn-secondary tg-icon-btn" data-tg-bot-action="start" data-bot-id="${esc(b.id)}" title="ACTIVE: starts authorized Telegram bot collection"><span class="material-symbols-outlined" aria-hidden="true">${b.state === 'error' ? 'refresh' : 'play_arrow'}</span> ${b.state === 'error' ? 'Retry' : (b.state === 'paused' ? 'Resume' : 'Start Collection')}</button>`}



                    <button class="btn-secondary tg-icon-btn" data-tg-bot-action="messages" data-bot-id="${esc(b.id)}"><span class="material-symbols-outlined" aria-hidden="true">drafts</span> Messages</button>



                    <button class="btn-secondary tg-icon-btn tg-danger-action" data-tg-bot-action="delete" data-bot-id="${esc(b.id)}" title="Remove this bot and all its collected data"><span class="material-symbols-outlined" aria-hidden="true">delete</span> Delete</button>



                </div>



                <div class="tg-bot-note" style="font-size:0.72rem; color:var(--text-muted);"></div>`;



            box.appendChild(card);



        });



        if (typeof tgToggleMode === 'function') {



            tgToggleMode();



        }



    }







    async function tgBotAction(id, action) {



        if (action === 'messages') {



            const sel = document.getElementById('tg-msg-bot');



            sel.value = id;



            tgLoadMessages(true);



            document.getElementById('tg-explorer-container').scrollIntoView({ behavior: 'smooth', block: 'start' });



            return;



        }



        if (action === 'delete') {

            const okDel = typeof window.mantisConfirm === 'function'
                ? await window.mantisConfirm({ title: 'Delete Bot', message: 'Delete this bot and all its collected messages? This cannot be undone.', danger: true })
                : window.confirm('Delete this bot and all its collected messages? This cannot be undone.');
            if (!okDel) return;







            const btn = document.querySelector(`button[data-tg-bot-action="delete"][data-bot-id="${CSS.escape(id)}"]`);



            let origHtml = '';



            if (btn) {



                origHtml = btn.innerHTML;



                btn.innerHTML = '<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Deleting...';



                btn.disabled = true;



                btn.style.opacity = '0.7';



            }







            try {



                const res = await fetch(`/api/tg/bots/${encodeURIComponent(id)}`, { method: 'DELETE' });



                const d = await res.json().catch(() => ({}));



                if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);



                showNotification('Bot deleted.');



                tgLoadBots();



                tgLoadMessages(true);



            } catch (e) {



                showNotification(`Delete failed: ${e.message}`);



                if (btn) {



                    btn.innerHTML = origHtml;



                    btn.disabled = false;



                    btn.style.opacity = '';



                }



            }



            return;



        }



        if (action === 'start' || action === 'validate') {
            const confirmMsg = action === 'validate'
                ? 'Validate this bot token against Telegram (getMe)?'
                : 'Start authorized Telegram bot message collection? Mode A will automatically send /start via your MTProto session and resolve your destination chat ID; existing webhooks are never modified.';
            const ok = typeof window.mantisConfirm === 'function'
                ? await window.mantisConfirm({ title: 'Confirm Telegram Request', message: confirmMsg })
                : window.confirm(confirmMsg);
            if (!ok) return;
        }

        const actionBtn = document.querySelector(`button[data-tg-bot-action="${CSS.escape(action)}"][data-bot-id="${CSS.escape(id)}"]`);
        const origActionHtml = actionBtn ? actionBtn.innerHTML : '';
        if (actionBtn) {
            actionBtn.disabled = true;
            actionBtn.innerHTML = '<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Working…';
        }

        const note = (msg) => showNotification(msg);

        try {
            let res;
            if (action === 'validate') {
                res = await fetch(`/api/tg/bots/${encodeURIComponent(id)}/validate`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({}) });
            } else {
                res = await fetch(`/api/tg/bots/${encodeURIComponent(id)}/${action}`, { method: 'POST' });
            }
            const d = await res.json().catch(() => ({}));
            if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);
            if (action === 'validate') {
                note(d.username ? `Token valid — @${d.username}` : 'Token valid');
            } else if (action === 'start') {
                note('Collection started');
            } else {
                note('Done');
            }
            tgLoadBots();
            if (action === 'start' && typeof window._tgStartAutoRefresh === 'function') {
                window._tgStartAutoRefresh();
            }
        } catch (e) {
            note(`Failed: ${e.message}`);
            if (actionBtn && actionBtn.isConnected) {
                actionBtn.innerHTML = origActionHtml;
                actionBtn.disabled = false;
            }
        }



    }







    async function tgLoadMessages(reset, silent = false) {
        // The automatic refresh waits for a request of the analyst. Only the newest answer is shown.
        if (silent && tgMsgBusy) return;
        const request = ++tgMsgRequest;
        tgMsgBusy = !silent;



        const box = document.getElementById('tg-messages');



        if (reset && !silent) { tgMsgOffset = 0; box.innerHTML = ''; }



        if (reset) { tgMsgOffset = 0; }



        document.getElementById('tg-msg-count').textContent = '…';



        if (reset && !silent) box.innerHTML = '<div style="color:var(--text-muted); padding:14px;"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Loading messages…</div>';



        const q = new URLSearchParams({



            bot_id: document.getElementById('tg-msg-bot').value || '',



            text: document.getElementById('tg-msg-text').value || '',



            msg_type: document.getElementById('tg-msg-type').value || '',



            date_from: document.getElementById('tg-msg-from').value || '',



            date_to: document.getElementById('tg-msg-to').value || '',



            limit: String(TG_MSG_PAGE), offset: String(tgMsgOffset)



        });



        try {



            const res = await fetch(`/api/tg/messages?${q.toString()}`);



            const d = await res.json();
            if (request !== tgMsgRequest) return;



            if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);



            if (reset) box.innerHTML = '';



            document.getElementById('tg-msg-count').textContent = `${d.total || 0} messages`;



            if (!d.messages || !d.messages.length) {

                if (reset) {
                    const selBotId = document.getElementById('tg-msg-bot').value || '';
                    const hasSearchFilters = Boolean(
                        (document.getElementById('tg-msg-text').value || '').trim() ||
                        (document.getElementById('tg-msg-type').value || '') ||
                        (document.getElementById('tg-msg-from').value || '') ||
                        (document.getElementById('tg-msg-to').value || '')
                    );
                    const relevantBots = selBotId ? _tgLastBots.filter(b => b.id === selBotId) : _tgLastBots;
                    const activeBot = relevantBots.find(b => b.job_running);
                    const failedBot = relevantBots.length > 0 && relevantBots.every(b => b.state === 'error')
                        ? relevantBots[0]
                        : null;

                    if (hasSearchFilters) {
                        box.innerHTML = `<div class="empty-state"><span class="material-symbols-outlined" aria-hidden="true">search</span><p>No messages match your current filters. Adjust or reset filters to view archived messages.</p></div>`;
                    } else if (activeBot) {
                        box.innerHTML = `<div class="empty-state"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span><p>Collection is running. Forwarded messages will appear here automatically as they are persisted.</p></div>`;
                    } else if (failedBot) {
                        box.innerHTML = `<div class="empty-state"><span class="material-symbols-outlined" style="color:var(--danger);" aria-hidden="true">warning</span><p>Collection failed: ${esc(failedBot.last_error || 'Check bot status above')}.</p></div>`;
                    } else {
                        box.innerHTML = `<div class="empty-state"><span class="material-symbols-outlined" aria-hidden="true">drafts</span><p>No collected messages yet. Configure a bot above and click Start Collection.</p></div>`;
                    }
                }

                document.getElementById('tg-msg-more').style.display = 'none';

                return;

            }



            d.messages.forEach(m => {



                const el = document.createElement('div');
                el.className = 'tg-msg-card';
                const typeIcon = { text: 'chat_bubble', photo: 'image', document: 'draft', video: 'videocam', audio: 'music_note', voice: 'mic', sticker: 'sentiment_satisfied' }[m.msg_type] || 'chat_bubble';

                el.innerHTML = `
                    <div style="display:flex; align-items:center; gap:8px; justify-content:space-between;">
                        <div style="display:flex; align-items:center; gap:8px;">
                            <span style="display:inline-flex; align-items:center; justify-content:center; width:28px; height:28px; border-radius:6px; background:rgba(255,255,255,0.06); color:var(--text-muted); font-size:0.8rem;"><span class="material-symbols-outlined" aria-hidden="true">${typeIcon}</span></span>
                            <div>
                                <span style="font-weight:600; font-size:0.85rem; color:var(--text-main);">${esc(m.sender || 'Unknown')}</span>
                                <span style="font-size:0.75rem; color:var(--text-muted); margin-left:6px;"><span class="material-symbols-outlined ms-xs" aria-hidden="true">arrow_forward</span> Chat <span style="font-family:var(--font-mono);">${esc(m.chat_id || '—')}</span></span>
                            </div>
                        </div>
                        <div style="display:flex; align-items:center; gap:6px; flex-shrink:0;">
                            ${m.forwarded ? '<span class="tg-msg-meta-chip">forwarded</span>' : ''}
                            ${m.copied ? '<span class="tg-msg-meta-chip">copied</span>' : ''}
                            <span style="font-size:0.72rem; color:var(--text-muted); font-family:var(--font-mono);">${esc((m.timestamp || '').replace('T', ' '))}</span>
                            <span style="font-size:0.68rem; color:var(--text-muted); font-family:var(--font-mono);">#${esc(String(m.message_id))}</span>
                        </div>
                    </div>
                    ${m.text ? `<div class="tg-msg-text">${esc(m.text)}</div>` : ''}
                    ${m.msg_type === 'photo' && !m.file_name ? `<div style="font-size:0.75rem; color:var(--text-muted); display:flex; align-items:center; gap:6px; padding:6px 10px; background:rgba(255,255,255,0.03); border-radius:6px; border:1px solid var(--border);"><span class="material-symbols-outlined" aria-hidden="true">image</span> <span style="font-family:var(--font-mono);">Photo</span></div>` : ''}
                    ${m.file_name ? `<div style="font-size:0.75rem; color:var(--text-muted); display:flex; align-items:center; gap:6px; padding:6px 10px; background:rgba(255,255,255,0.03); border-radius:6px; border:1px solid var(--border);"><span class="material-symbols-outlined" aria-hidden="true">attach_file</span> <span style="font-family:var(--font-mono);">${esc(m.file_name)}</span>${m.file_size ? ` <span>(${esc(String(m.file_size))} bytes)</span>` : ''}${m.mime_type ? ` · ${esc(m.mime_type)}` : ''}</div>` : ''}
                    ${m.caption ? `<div class="tg-msg-text" style="font-style:italic;">${esc(m.caption)}</div>` : ''}
                    ${m.reply_to ? `<div style="font-size:0.72rem; color:var(--text-muted);"><span class="material-symbols-outlined" aria-hidden="true">reply</span> Reply to msg #${esc(String(m.reply_to))}</div>` : ''}`;



                box.appendChild(el);



            });



            tgMsgOffset += d.messages.length;



            document.getElementById('tg-msg-more').style.display = tgMsgOffset < (d.total || 0) ? '' : 'none';



        } catch (e) {
            if (request !== tgMsgRequest) return;

            document.getElementById('tg-msg-count').textContent = 'Error loading messages';

            if (reset) box.innerHTML = `<div class="empty-state"><span class="material-symbols-outlined" style="color:var(--danger);" aria-hidden="true">warning</span><p>Could not load messages: ${esc(e.message)}</p></div>`;

            document.getElementById('tg-msg-more').style.display = 'none';

        } finally {
            if (request === tgMsgRequest) tgMsgBusy = false;
        }
    }







    let tgDiscData = { threatfox: [], urlscan: [], malwarebazaar: [], cti: [] };







    async function tgRunOneSource(source, query, size, keys) {



        // Independent per-source search: progress + failure isolated so one



        // dead provider never removes another provider's results.



        tgDiscStatusLine(source, 'searching');



        try {



            const res = await fetch('/api/tg/discover/search', {



                method: 'POST', headers: { 'Content-Type': 'application/json' },



                body: JSON.stringify({ source, query, size, ...keys })



            });



            const d = await res.json().catch(() => ({}));



            if (!res.ok) {



                if (res.status === 405) throw new Error('Server is running older code — stop it fully and restart run.bat');



                throw new Error(d.detail || `HTTP ${res.status}`);



            }



            const groups = ((d.grouped || {}).groups) || [];



            tgDiscStatusLine(source, 'done', ((d.grouped || {}).total || 0));



            return groups;



        } catch (e) {



            tgDiscStatusLine(source, 'failed', 0, e.message);



            return [];



        }



    }







    function tgDiscStatusLine(source, state, count, error) {



        const el = document.getElementById(`tg-disc-st-${source}`);



        if (!el) return;



        if (state === 'searching') {



            el.innerHTML = `<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Searching ${esc(source)}…`;



        } else if (state === 'done') {



            el.innerHTML = `${esc(source)} — <b style="color:var(--accent);">${count}</b> artifact(s)`;



        } else {



            el.innerHTML = `${esc(source)} — <b style="color:var(--danger);">Failed</b>${error ? `: ${esc(error)}` : ''}`;



        }



    }







    async function tgRunDiscovery() {



        const box = document.getElementById('tg-disc-results');



        const query = document.getElementById('tg-disc-query').value || 'api.telegram.org';



        const size = parseInt(document.getElementById('tg-disc-size').value || '50', 10) || 50;



        const keys = {



            abusech_key: localStorage.getItem('ioc_abusech_key') || '',



            urlscan_key: localStorage.getItem('ioc_urlscan_key') || ''



        };



        tgDiscGroups = [];



        tgDiscKindFilter = '';



        tgDiscSourceFilter = '';



        box.innerHTML = `<div id="tg-disc-st-threatfox" style="font-size:0.8rem; color:var(--text-muted); margin-bottom:4px;"></div>



            <div id="tg-disc-st-urlscan" style="font-size:0.8rem; color:var(--text-muted); margin-bottom:8px;"></div>



            <div style="color:var(--text-muted); padding:6px 0;"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Running passive discovery…</div>`;



        const [tf, us] = await Promise.all([



            tgRunOneSource('threatfox', query, size, keys),



            tgRunOneSource('urlscan', query, size, keys)



        ]);



        tgDiscGroups = [...tf, ...us];



        tgRenderDiscovery();



    }







    const tgDiscSourceSel = () => (document.getElementById('tg-disc-source')?.value || 'all');



    let tgDiscGroups = [];



    let tgDiscKindFilter = '';



    let tgDiscSourceFilter = '';







    const TG_KIND_LABEL = { bot_token: 'BOT TOKEN', chat_id: 'CHAT ID', api_url: 'API URL', bot_username: 'BOT USERNAME' };







    function tgRenderDiscovery() {



        const box = document.getElementById('tg-disc-results');



        let groups = tgDiscGroups || [];



        if (tgDiscSourceFilter) groups = groups.filter(g => g.source === tgDiscSourceFilter);



        if (tgDiscKindFilter) {



            groups = groups



                .map(g => ({ ...g, artifacts: (g.artifacts || []).filter(a => a.type === tgDiscKindFilter) }))



                .filter(g => g.artifacts.length);



        }



        const total = groups.reduce((n, g) => n + (g.artifacts || []).length, 0);



        const hosts = new Set(groups.map(g => g.host).filter(Boolean)).size;



        const sources = [...new Set(groups.map(g => g.source).filter(Boolean))];



        const kindPill = (label, kind) => `<button class="galaxy-subtab${tgDiscKindFilter === kind ? ' active' : ''}" data-tgkindf="${esc(kind)}" style="font-size: 0.75rem;">${esc(label)}</button>`;



        const srcPill = (label, src) => `<button class="galaxy-subtab${tgDiscSourceFilter === src ? ' active' : ''}" data-tgsrcf="${esc(src)}" style="font-size: 0.75rem;">${esc(label)}</button>`;



        let html = '';



        if (tgDiscGroups.length || total) {



            html += `<div style="font-size:0.85rem; font-weight:700; color:var(--text-main); margin:2px 0;">Discovery Results</div>`;



            html += `<div style="font-size:0.78rem; color:var(--text-muted); margin-bottom:6px;">Found ${total} artifact(s) across ${hosts} host(s)${sources.length > 1 ? ` from ${sources.length} sources` : sources.length ? ` from ${esc(sources[0])}` : ''}.</div>`;



            html += `<div style="display:flex; gap:6px; flex-wrap:wrap; margin-bottom:4px;">`



                + kindPill('All', '') + kindPill('Bot Tokens', 'bot_token') + kindPill('API URLs', 'api_url') + kindPill('Chat IDs', 'chat_id') + kindPill('Bot Usernames', 'bot_username') + `</div>`;



            if (sources.length > 1) {



                html += `<div style="display:flex; gap:6px; flex-wrap:wrap; margin-bottom:8px;">`



                    + srcPill('All sources', '') + sources.map(s => srcPill(s, s)).join('') + `</div>`;



            }



        }



        groups.forEach((g, gi) => {



            const tokens = (g.artifacts || []).filter(a => a.type === 'bot_token');



            const chats = [...new Set((g.artifacts || []).filter(a => a.type === 'chat_id').map(a => a.normalized_value))];



            const fams = [...new Set((g.artifacts || []).map(a => a.malware_family).filter(Boolean))];



            html += `<div style="background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.08); border-radius: 8px; padding: 12px 14px; margin-bottom: 8px;">



                <div style="display:flex; justify-content:space-between; gap:10px; align-items:center; margin-bottom:2px;">



                    <span style="font-size:0.75rem; font-weight:700; color:var(--text-main);">${esc(g.source || '')}</span>



                    <span style="font-size:0.72rem; color:var(--text-muted);">${esc((g.observed_at || '').slice(0, 10))}</span>



                </div>



                ${g.source_url ? `<div style="font-family:var(--font-mono); font-size:0.75rem; color:var(--accent); overflow-wrap:anywhere; margin-bottom:8px;">${esc(g.source_url)}</div>` : ''}



                ${g.title && g.title !== g.source_url ? `<div style="font-size:0.78rem; color:var(--text-muted); margin-bottom:8px;">${esc(g.title)}</div>` : ''}`;



            tokens.forEach((t, ti) => {



                const key = `${gi}:${ti}`;



                const chatCsv = chats.join(', ');



                html += `<div style="margin:8px 0; padding:8px 10px; background:rgba(0,0,0,0.25); border-radius:6px;">



                    <div style="font-size:0.68rem; font-weight:700; letter-spacing:1px; color:var(--accent); margin-bottom:4px;">BOT TOKEN${t.seen_in && t.seen_in.length ? `<span style="color:var(--text-muted); font-weight:400;"> · seen in ${esc(t.seen_in.join(', '))}</span>` : ''}</div>



                    <div class="tg-tok" data-tgkey="${esc(key)}" data-full="${esc(t.normalized_value)}" data-masked="1" style="font-family:var(--font-mono); font-size:0.82rem; color:var(--text-main); overflow-wrap:anywhere; margin-bottom:6px;">${esc(tgMask(t.observed_value || t.normalized_value))}</div>



                    <div style="font-size:0.72rem; color:var(--text-muted); font-family:var(--font-mono); margin-bottom:6px;">Chat ID&nbsp;&nbsp;${esc(chatCsv || '—')}</div>



                    <div style="font-size:0.72rem; color:var(--text-muted); font-family:var(--font-mono); margin-bottom:6px;">Host&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;${esc(g.host || '—')}</div>



                    <div style="display:flex; gap:6px; flex-wrap:wrap;">



                        <button class="btn-secondary tg-tok-copy" data-tgkey="${esc(key)}" style="padding:4px 10px; font-size:0.75rem;">Copy</button>



                        <button class="btn-secondary tg-tok-reveal" data-tgkey="${esc(key)}" style="padding:4px 10px; font-size:0.75rem;">Reveal</button>



                        ${g.source_url ? `<a class="btn-secondary" href="${esc(g.source_url)}" target="_blank" rel="noopener" style="padding:4px 10px; font-size:0.75rem; text-decoration:none;">Open Source</a>` : ''}



                        <button class="btn-secondary tg-tok-use" data-token="${esc(t.normalized_value)}" data-chat="${esc(chatCsv)}" style="padding:4px 10px; font-size:0.75rem;" title="Fill the Dump Messages form (no Telegram contact)">Use in Dump Messages</button>



                    </div>



                </div>`;



            });



            const others = (g.artifacts || []).filter(a => a.type !== 'bot_token');



            others.forEach(a => {



                const label = TG_KIND_LABEL[a.type] || (a.type || '').toUpperCase();



                html += `<div style="display:flex; gap:10px; font-size:0.78rem; margin-top:4px; flex-wrap:wrap;">



                    <span style="font-size:0.68rem; font-weight:700; letter-spacing:1px; color:var(--text-muted); min-width:96px;">${esc(label)}</span>



                    <span style="font-family:var(--font-mono); color:var(--text-main); overflow-wrap:anywhere;">${esc(a.type === 'bot_token' ? tgMask(a.observed_value) : (a.observed_value || a.normalized_value))}</span>



                </div>`;



            });



            if (g.host) html += `<div style="display:flex; gap:10px; font-size:0.78rem; margin-top:4px;"><span style="font-size:0.68rem; font-weight:700; letter-spacing:1px; color:var(--text-muted); min-width:96px;">HOST</span><span style="font-family:var(--font-mono); color:var(--text-main);">${esc(g.host)}</span></div>`;



            if (fams.length) html += `<div style="margin-top:6px; display:flex; gap:6px; flex-wrap:wrap;">${fams.map(f => `<span class="galaxy-chip" style="cursor:default;">${esc(f)}</span>`).join('')}</div>`;



            html += `</div>`;



        });



        if (!tgDiscGroups.length && !total) {



            html = `<div style="background: rgba(255,255,255,0.02); border: 1px dashed rgba(255,255,255,0.12); border-radius: 8px; padding: 22px; text-align: center;">



                <div style="font-weight:700; color:var(--text-main); margin-bottom:4px;">No discovery results yet</div>



                <div style="font-size:0.8rem; color:var(--text-muted);">Search existing intelligence sources for Telegram bot artifacts.</div>



            </div>`;



        }



        box.innerHTML = html;



    }







    function tgCopyToken(value, btn) {



        if (!value) return;



        const done = () => showNotification('Token copied to clipboard');



        if (navigator.clipboard && navigator.clipboard.writeText) {



            navigator.clipboard.writeText(value).then(done).catch(() => showNotification('Copy failed'));



        } else {



            showNotification('Clipboard unavailable');



        }



        if (btn) {



            const orig = btn.textContent;



            btn.textContent = 'Copied';



            setTimeout(() => { btn.textContent = orig; }, 1200);



        }



    }







    function tgUseInDumpMessages(token, chatId) {



        // Passive: fill the Dump Messages form. Telegram is NOT contacted.



        const nav = document.querySelector('.nav-item[data-tab="tg-invest"]');



        if (nav) nav.click();



        setTimeout(() => {



            const tokInput = document.getElementById('tg-bot-token');



            const chatInput = document.getElementById('tg-bot-chat');



            if (tokInput) tokInput.value = token || '';



            if (chatInput && chatId) chatInput.value = chatId;



            showNotification('Dump Messages form filled — review and Start Collection when ready (Telegram untouched)');



            if (tokInput) tokInput.scrollIntoView({ behavior: 'smooth', block: 'center' });



        }, 150);



    }







    async function tgValidateArtifact(group, index) {



        const art = ((tgDiscData[group] || [])[index]) || null;



        const raw = (art && art.value) || '';



        if (!raw) {



            showNotification('Artifact data expired — run discovery again');



            return;



        }



        if (!window.confirm('ACTIVE OPERATION — validate this credential against Telegram (getMe)? Continue?')) return;



        try {



            const res = await fetch('/api/tg/artifacts/validate-direct', {



                method: 'POST', headers: { 'Content-Type': 'application/json' },



                body: JSON.stringify({ value: raw })



            });



            const d = await res.json().catch(() => ({}));



            if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);



            showNotification(d.username ? `Token valid — @${d.username}` : 'Token valid');



        } catch (e) {



            showNotification(`Validation failed: ${e.message}`);



        }



    }








    const TG_SIGNAL_LABEL = { 'api.telegram.org': 'Telegram API', 'telegram bot api': 'Telegram API', 'bot token': 'Bot Token', 'chat_id': 'Chat ID', 'sendmessage': 'sendMessage', 'senddocument': 'sendDocument', 'sendphoto': 'sendPhoto' };







    function tgRenderStream() {



        const box = document.getElementById('tg-stream-results');



        let d = { reports: [], artifacts: [], malware: [] };



        try { d = { ...d, ...JSON.parse(box.dataset.stream || '{}') }; } catch (_) { /* keep empty */ }



        document.querySelectorAll('[data-tgstream]').forEach(b => b.classList.toggle('active', b.dataset.tgstream === tgStreamFilter));



        let html = '';



        const show = (k) => tgStreamFilter === 'all' || tgStreamFilter === k;



        if (show('reports')) {



            html += `<div style="font-weight:700; color:var(--text-main); margin:6px 0;">CTI Reports (${(d.reports || []).length})</div>`;



            html += (d.reports || []).slice(0, 30).map(r => {



                const sigs = r.signals && r.signals.length ? r.signals : (r.matched_signal ? [r.matched_signal] : []);



                return `



                <div style="background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.08); border-radius: 8px; padding: 12px 14px; margin-bottom: 8px;">



                    <div style="display:flex; justify-content:space-between; gap:10px; align-items:center; margin-bottom:2px;">



                        <span style="font-size:0.68rem; font-weight:700; letter-spacing:1px; color:var(--text-muted);">CTI REPORT</span>



                        <span style="font-size:0.75rem; color:var(--accent); font-weight:600;">${esc(r.source || '')}</span>



                    </div>



                    <div style="font-weight:700; font-size:0.95rem; color:var(--text-main); overflow-wrap:anywhere; margin-bottom:2px;">${esc(r.title || 'Untitled')}</div>



                    <div style="font-size:0.72rem; color:var(--text-muted); margin-bottom:8px;">${esc((r.published || '').slice(0, 10))}</div>



                    <div style="font-size:0.68rem; font-weight:700; letter-spacing:1px; color:var(--text-muted); margin-bottom:4px;">SIGNALS</div>



                    <div style="display:flex; gap:6px; flex-wrap:wrap; margin-bottom:10px;">${sigs.map(s => `<span class="galaxy-chip" style="cursor:default;">${esc(TG_SIGNAL_LABEL[(s || '').toLowerCase()] || s)}</span>`).join('')}</div>



                    <div style="display:flex; gap:8px; flex-wrap:wrap;">



                        <button class="cti-open-article btn-secondary" data-article-id="${esc(String(r.article_id))}" style="padding:4px 10px; font-size:0.75rem;">Open Article</button>



                        <a href="#" class="pivot-link btn-secondary" data-type="keyword" data-indicator="${esc(r.title || '')}" style="padding:4px 10px; font-size:0.75rem; text-decoration:none;">Keyword Lookup</a>



                    </div>



                </div>`;



            }).join('') || `<div class="hash-intel-empty">No Telegram-signal reports collected yet.</div>`;



        }



        if (show('artifacts')) {



            html += `<div style="font-weight:700; color: var(--text-main); margin:6px 0;">Artifacts (${(d.artifacts || []).length})</div>`;



            html += (d.artifacts || []).slice(0, 30).map((a, i) => `



                <div style="background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.08); border-radius: 6px; padding: 10px 12px; margin-bottom: 8px; font-size:0.8rem;">



                    <div style="display:flex; justify-content:space-between; gap:10px; align-items:center;">



                        <span style="font-size:0.7rem; font-weight:700; letter-spacing:1px; color:var(--accent);">${esc((a.kind || '').toUpperCase().replace('_', ' '))}</span>



                        <span style="font-size:0.72rem; color:var(--text-muted);">${esc(a.source || '')} · obs ${esc((a.first_seen || '').slice(0, 10))} – ${esc((a.last_seen || '').slice(0, 10))}</span>



                    </div>



                    <div class="tg-tok" data-tgkey="stream:${i}" data-full="${esc(a.value || '')}" data-masked="1" style="font-family:var(--font-mono); overflow-wrap:anywhere; margin:6px 0;">${esc(tgMask(a.observed_value || a.value))}</div>



                    <div style="display:flex; gap:6px; flex-wrap:wrap;">



                        <button class="btn-secondary tg-tok-reveal" data-tgkey="stream:${i}" style="padding:4px 10px; font-size:0.75rem;">Reveal</button>



                        <button class="btn-secondary tg-tok-copy" data-tgkey="stream:${i}" style="padding:4px 10px; font-size:0.75rem;">Copy</button>



                        ${a.link ? `<a class="btn-secondary" href="${esc(a.link)}" target="_blank" rel="noopener" style="padding:4px 10px; font-size:0.75rem; text-decoration:none;">Open Source</a>` : ''}



                        ${(a.kind === 'bot_token') ? `<button class="btn-secondary tg-tok-use" data-token="${esc(a.value || '')}" data-chat="" style="padding:4px 10px; font-size:0.75rem;" title="Fill the Dump Messages form (no Telegram contact)">Use in Dump Messages</button>` : ''}



                    </div>



                </div>`).join('') || `<div class="hash-intel-empty">No stored artifacts. Run Find Bots discovery first.</div>`;



        }



        if (show('malware')) {



            html += `<div style="font-weight:700; color: var(--text-main); margin:6px 0;">Malware (${(d.malware || []).length})</div>`;



            html += (d.malware || []).slice(0, 30).map(s => `



                <div style="background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.08); border-radius: 6px; padding: 10px 12px; margin-bottom: 8px; font-size:0.8rem;">



                    <div style="font-weight:600; color:var(--text-main);">${esc(s.signature || s.file_name || 'Unknown family')}</div>



                    <div style="font-family:var(--font-mono); font-size:0.75rem; color:var(--text-muted); overflow-wrap:anywhere; margin:4px 0;">${esc(s.sha256 || '')}</div>



                    <div style="color:var(--text-muted); font-size:0.75rem;">${esc(s.file_name || '')} · first seen ${esc((s.first_seen || '').slice(0, 10))} · Telegram evidence: matched <span style="font-family:var(--font-mono);">telegram_bot_api</span> YARA rule</div>



                    <div style="margin-top:8px; display:flex; gap:6px; flex-wrap:wrap;">



                        <a href="#" class="pivot-link btn-secondary" data-type="hash" data-indicator="${esc(s.sha256 || '')}" style="padding:4px 10px; font-size:0.75rem; text-decoration:none;">Hash Lookup</a>



                        <a class="btn-secondary" href="https://bazaar.abuse.ch/sample/${esc(s.sha256 || '')}/" target="_blank" rel="noopener" style="padding:4px 10px; font-size:0.75rem; text-decoration:none;">Open Source</a>



                    </div>



                </div>`).join('') || `<div class="hash-intel-empty">No recent telegram_bot_api samples (needs Abuse.ch key).</div>`;



        }



        box.innerHTML = html;



    }







    function tgShowView(view) {



        if (view !== 'tg-invest' && view !== 'tg-info' && view !== 'tg-channel-mon' && view !== 'tg-auth-settings') view = 'tg-channel-mon';



        tgView = view;



        const monView = document.getElementById('tg-channel-mon-view');



        const authSettingsView = document.getElementById('tg-auth-settings-view');



        const investView = document.getElementById('tg-invest-view');



        const infoView = document.getElementById('tg-info-view');



        const explorerContainer = document.getElementById('tg-explorer-container');







        // Hide all views



        [monView, authSettingsView, investView, infoView].forEach(el => {



            if (el) {



                el.style.display = 'none';



                el.classList.remove('tg-toolkit-visible');



            }



        });







        // Show the active view



        const activeView = {

            'tg-channel-mon': monView,

            'tg-auth-settings': authSettingsView,

            'tg-invest': investView,

            'tg-info': infoView

        }[view];

        const toolkitTabsBar = document.getElementById('tg-toolkit-tabs');
        const isToolkitTab = view === 'tg-invest' || view === 'tg-info';
        if (toolkitTabsBar) {
            toolkitTabsBar.style.display = isToolkitTab ? 'inline-flex' : 'none';
            if (isToolkitTab) {
                tgToolkitSubtab = view;
                toolkitTabsBar.querySelectorAll('[data-tg-toolkit-tab]').forEach(btn => {
                    const isActive = btn.dataset.tgToolkitTab === view;
                    btn.classList.toggle('active', isActive);
                    btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
                });
            }
        }

        if (activeView) {

            activeView.style.removeProperty('display');

            activeView.classList.add('tg-toolkit-visible');

        }

        // Explorer container: visible only in dump messages view
        if (explorerContainer) explorerContainer.style.display = view === 'tg-invest' ? '' : 'none';

        if (view === 'tg-invest' && !tgDumpDataLoaded) {
            tgDumpDataLoaded = true;
            tgLoadBots();
            tgLoadMessages(true);
            if (typeof window.checkAuthStatus === 'function') window.checkAuthStatus();
        }



        if (view === 'tg-channel-mon') {
            tgMonitorAuthenticated = false;
            document.getElementById('tg-monitor-content').hidden = true;
            document.getElementById('tg-monitor-auth-notice').hidden = false;
            document.getElementById('tg-monitor-auth-title').textContent = 'Checking authentication';
            document.getElementById('tg-monitor-auth-message').textContent = 'Checking your Telegram connection…';
            if (typeof window.checkAuthStatus === 'function') window.checkAuthStatus();
        }



        if (view === 'tg-auth-settings') {



            if (typeof window.checkAuthStatus === 'function') window.checkAuthStatus();



        }



    }







    async function openTg(tab) {



        document.getElementById('tg-pane').style.display = 'flex';



        if (!tgBound) {



            tgBound = true;







            // --- Telegram Channel Monitoring Event Listeners ---



            const categoryOptions = Object.entries(TG_CATEGORIES).map(([id, label]) => `<option value="${id}">${label}</option>`).join('');
            document.getElementById('tg-feed-cat-filter').insertAdjacentHTML('beforeend', categoryOptions);
            document.getElementById('tg-add-chan-cat').innerHTML = categoryOptions;
            const monitorTabs = document.querySelectorAll('#tg-channel-mon-section [data-tgtab]');
            monitorTabs.forEach(btn => {
                btn.addEventListener('click', () => {
                    const tabKey = btn.dataset.tgtab;
                    monitorTabs.forEach(b => b.classList.toggle('active', b === btn));
                    document.querySelectorAll('#tg-channel-mon-section .sigma-view').forEach(v => v.classList.toggle('active', v.id === `tg-subtab-${tabKey}`));
                    window.dispatchEvent(new Event('mantis:subtab'));
                    if (tabKey === 'live-feed') tgLoadLiveFeed();
                    else if (tabKey === 'channels') tgLoadMonitoredChannels();
                    else if (tabKey === 'targets') tgLoadTargets();
                });
            });
            for (const [form, run] of [['tg-add-chan-form', tgAddMonitoredChannel], ['tg-target-form', tgAddTargetAsset], ['tg-disc-form', tgDiscoverChannelRecommendations]]) {
                document.getElementById(form).addEventListener('submit', e => { e.preventDefault(); run(); });
            }
            document.getElementById('tg-live-feed-list').addEventListener('click', e => {
                const more = e.target.closest('.tgm-more');
                if (more) more.textContent = more.previousElementSibling.classList.toggle('expanded') ? 'Show less' : 'Show more';
            });
            document.getElementById('tg-feed-refresh')?.addEventListener('click', async () => {



                await tgSyncAllChannels();



                tgLoadLiveFeed();



                tgLoadMonitorStats();



            });



            document.getElementById('tg-feed-cat-filter')?.addEventListener('change', () => tgLoadLiveFeed(1));
            document.getElementById('tg-feed-targets')?.addEventListener('change', () => tgLoadLiveFeed(1));



            document.getElementById('tg-feed-view-card')?.addEventListener('click', () => setTgFeedViewMode('card'));



            document.getElementById('tg-feed-view-list')?.addEventListener('click', () => setTgFeedViewMode('list'));










            document.getElementById('tg-monitor-auth-settings').addEventListener('click', () => {
                document.querySelector('.nav-item[data-tab="tg-auth-settings"]')?.click();
            });
            // Telegram Toolkit horizontal tabs (Dump Messages / Bot Info Lookup)
            document.querySelectorAll('#tg-toolkit-tabs [data-tg-toolkit-tab]').forEach(btn => {
                btn.addEventListener('click', () => {
                    const targetTab = btn.dataset.tgToolkitTab;
                    if (targetTab && targetTab !== tgView) {
                        tgShowView(targetTab);
                    }
                });
            });

            // Restore the saved feed layout; data loads after authentication.
            setTgFeedViewMode(tgFeedViewMode);

            // Background Polling for true Live Feed (every 30s)



            setInterval(async () => {



                const subtab = document.getElementById('tg-subtab-live-feed');



                if (tgView === 'tg-channel-mon' && tgMonitorAuthenticated && subtab?.classList.contains('active') && !tgIsSyncingAll) {



                    await tgSyncAllChannels();



                    tgLoadLiveFeed();



                    tgLoadMonitorStats();



                }



            }, 30000);







            document.getElementById('tg-bot-token-toggle')?.addEventListener('click', () => {
                const inp = document.getElementById('tg-bot-token');
                const icon = document.querySelector('#tg-bot-token-toggle .material-symbols-outlined');
                if (!inp) return;
                const show = inp.type === 'password';
                inp.type = show ? 'text' : 'password';
                if (icon) icon.textContent = show ? 'visibility_off' : 'visibility';
            });

            document.getElementById('tg-bot-add').addEventListener('click', async (e) => {
                const btn = e.target.closest('button');
                const origHtml = btn.innerHTML;
                const mode = document.getElementById('tg-bot-mode').value;
                const opchat = document.getElementById('tg-bot-chat').value.trim();
                const dstchat = document.getElementById('tg-bot-dstchat').value.trim();
                const token = document.getElementById('tg-bot-token').value.trim();
                const transport = document.getElementById('tg-global-mode-a')?.checked ? 'native' : 'manual';
                const maxMessages = Number(document.getElementById('tg-bot-limit')?.value || 500);

                if (!token) return showNotification('Bot token is required');
                if (!opchat) return showNotification('Operator chat ID is required');
                if (transport === 'manual' && !dstchat) {
                    return showNotification('Manual mode (Mode B) requires your destination chat ID');
                }

                btn.innerHTML = '<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Adding…';
                btn.disabled = true;

                try {
                    const res = await fetch('/api/tg/bots', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            token,
                            chat_id: opchat,
                            dest_chat_id: dstchat,
                            mode,
                            transport,
                            max_messages: maxMessages,
                        }),
                    });
                    const d = await res.json();
                    if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);
                    document.getElementById('tg-bot-token').value = '';
                    document.getElementById('tg-bot-chat').value = '';
                    document.getElementById('tg-bot-dstchat').value = '';
                    showNotification('Bot added. Click Start Collection to begin.');
                    tgLoadBots();
                } catch (err) {
                    showNotification(`Error adding bot: ${err.message}`);
                } finally {
                    btn.innerHTML = origHtml;
                    btn.disabled = false;
                }
            });

            // The messages are local, so every filter applies at once.
            let tgMsgTimer = null;
            const tgFilterMessages = () => { clearTimeout(tgMsgTimer); tgLoadMessages(true); };
            ['bot', 'type', 'from', 'to'].forEach(name => document.getElementById(`tg-msg-${name}`).addEventListener('change', tgFilterMessages));
            document.getElementById('tg-msg-text').addEventListener('input', () => { clearTimeout(tgMsgTimer); tgMsgTimer = setTimeout(tgFilterMessages, 300); });
            document.getElementById('tg-msg-text').addEventListener('keydown', (e) => {
                if (e.key === 'Enter') { e.preventDefault(); tgFilterMessages(); }
            });
            document.getElementById('tg-msg-clear')?.addEventListener('click', () => {
                clearTimeout(tgMsgTimer);
                document.getElementById('tg-msg-bot').value = '';
                document.getElementById('tg-msg-text').value = '';
                document.getElementById('tg-msg-type').value = '';
                document.getElementById('tg-msg-from').value = '';
                document.getElementById('tg-msg-to').value = '';
                tgLoadMessages(true);
            });
            const tgExportMessages = (fmt) => {
                const q = new URLSearchParams({
                    format: fmt,
                    bot_id: document.getElementById('tg-msg-bot').value || '',
                    text: document.getElementById('tg-msg-text').value || '',
                    msg_type: document.getElementById('tg-msg-type').value || '',
                    date_from: document.getElementById('tg-msg-from').value || '',
                    date_to: document.getElementById('tg-msg-to').value || '',
                });
                window.location.href = `/api/tg/messages/export?${q.toString()}`;
            };
            document.getElementById('tg-msg-export-csv')?.addEventListener('click', () => tgExportMessages('csv'));
            document.getElementById('tg-msg-export-json')?.addEventListener('click', () => tgExportMessages('json'));
            document.getElementById('tg-msg-export-jsonl')?.addEventListener('click', () => tgExportMessages('jsonl'));
            document.getElementById('tg-msg-more').addEventListener('click', () => tgLoadMessages(false));







            // Auto-refresh: poll every 5 s while any bot is RUNNING so the



            // message count, dump progress and new messages update automatically.



            let _tgRefreshTimer = null;



            const _tgAutoRefresh = async () => {



                try {



                    const r = await fetch('/api/tg/bots');



                    const d = await r.json();



                    const anyRunning = (d.bots || []).some(b => b.job_running);



                    tgRenderBots(d.bots || []);



                    const banner = document.getElementById('tg-active-banner');



                    if (banner) banner.style.display = anyRunning ? '' : 'none';



                    if (anyRunning) {
                        // Refresh messages silently only when on first page so pagination/scroll is preserved
                        if (tgMsgOffset <= TG_MSG_PAGE) {
                            tgLoadMessages(true, true);
                        }
                        _tgRefreshTimer = setTimeout(_tgAutoRefresh, 2500);
                    } else {
                        tgLoadMessages(true, true);
                        _tgRefreshTimer = null;
                    }



                } catch (e) {



                    _tgRefreshTimer = null;



                }



            };



            // Kick off auto-refresh whenever Start Collection is clicked



            window._tgStartAutoRefresh = () => {



                if (!_tgRefreshTimer) {



                    _tgRefreshTimer = setTimeout(_tgAutoRefresh, 3000);



                }



            };











            // Global Mode toggle handlers



            const tgToggleMode = () => {
                const modeA = document.getElementById('tg-global-mode-a').checked;
                const lblA = document.getElementById('lbl-mode-a');
                const lblB = document.getElementById('lbl-mode-b');
                if (lblA) lblA.classList.toggle('active', modeA);
                if (lblB) lblB.classList.toggle('active', !modeA);

                const exp = document.getElementById('tg-explorer-container');
                if (exp) exp.style.display = '';

                const tokenField = document.getElementById('tg-bot-token-field');
                if (tokenField) tokenField.style.display = 'flex';

                const dstField = document.getElementById('tg-bot-dstchat-field');
                if (dstField) dstField.style.display = 'flex';
                const dstHint = document.getElementById('tg-bot-dstchat-hint');
                if (dstHint) {
                    dstHint.textContent = modeA ? 'Optional — auto-resolved via MTProto' : 'Required';
                    dstHint.style.color = modeA ? 'var(--text-muted)' : 'var(--danger, #ff4d4f)';
                }
                const dstInput = document.getElementById('tg-bot-dstchat');
                if (dstInput) {
                    dstInput.placeholder = modeA ? 'Optional (auto-resolved from MTProto session)' : 'Your chat ID (after sending /start)';
                }

                const limitField = document.getElementById('tg-bot-limit-field');
                if (limitField) limitField.style.display = 'flex';

                const chatLabel = document.getElementById('tg-bot-chat-label');
                if (chatLabel) chatLabel.textContent = 'Operator chat ID';
                const chatInput = document.getElementById('tg-bot-chat');
                if (chatInput) chatInput.placeholder = 'Target operator chat ID';
                const operatorHint = document.getElementById('tg-bot-chat-hint');
                if (operatorHint) {
                    operatorHint.textContent = 'Required';
                    operatorHint.style.color = 'var(--danger, #ff4d4f)';
                }

                const addLabel = document.getElementById('tg-bot-add-label');
                if (addLabel) addLabel.textContent = 'Add Bot';

                const instructions = document.getElementById('tg-mode-b-instructions');
                if (instructions) instructions.style.display = modeA ? 'none' : 'block';
            };



            // attach global function so tgRenderBots can call it



            window.tgToggleMode = tgToggleMode;







            document.getElementById('tg-global-mode-a').addEventListener('change', tgToggleMode);



            document.getElementById('tg-global-mode-b').addEventListener('change', tgToggleMode);



            tgToggleMode();







            // MTProto Auth handlers
            let tgAuthStatusKnown = false;
            let tgAuthStatusRequest = 0;
            let tgModeManuallySelected = false;
            document.getElementById('tg-global-mode-a').addEventListener('change', () => { tgModeManuallySelected = true; });
            document.getElementById('tg-global-mode-b').addEventListener('change', () => { tgModeManuallySelected = true; });
            document.getElementById('tg-mode-auth-settings').addEventListener('click', () => {
                document.querySelector('.nav-item[data-tab="tg-auth-settings"]')?.click();
            });
            const updateTgModeAuth = (authenticated, failed = false, mtprotoPermitted = true, restrictionMsg = '') => {
                const modeA = document.getElementById('tg-global-mode-a');
                const modeB = document.getElementById('tg-global-mode-b');
                const canUseModeA = Boolean(authenticated && mtprotoPermitted);
                modeA.disabled = !canUseModeA;
                document.getElementById('lbl-mode-a').classList.toggle('tg-mode-locked', !canUseModeA);
                document.getElementById('tg-mode-auth-message').textContent = !mtprotoPermitted
                    ? (restrictionMsg || 'Mode A uses the shared administrator MTProto session and is restricted to administrators in Team Server mode. Use Mode B with your own bot token.')
                    : authenticated
                    ? 'Telegram MTProto session is connected. Mode A is ready to automatically send /start and resolve your destination chat ID.'
                    : failed ? 'Unable to verify Telegram session right now. Mode A is unavailable; use Mode B or check Telegram Auth Settings.'
                    : 'Connect your Telegram account in Telegram Auth Settings to enable Mode A (Automatic), or use Mode B (Manual).';
                if (!canUseModeA) {
                    modeA.checked = false;
                    modeB.checked = true;
                } else if (!tgAuthStatusKnown && !tgModeManuallySelected) {
                    modeA.checked = true;
                    modeB.checked = false;
                }
                tgAuthStatusKnown = true;
                tgToggleMode();
                tgMonitorAuthenticated = authenticated;
                const monitorNotice = document.getElementById('tg-monitor-auth-notice');
                const monitorContent = document.getElementById('tg-monitor-content');
                monitorNotice.hidden = authenticated;
                monitorContent.hidden = !authenticated;
                document.getElementById('tg-monitor-auth-title').textContent = failed ? 'Connection status unavailable' : 'Authentication required';
                document.getElementById('tg-monitor-auth-message').textContent = failed
                    ? 'Could not check your Telegram connection. Open settings and try again.'
                    : 'Connect your Telegram account to use Channel Monitor.';
                if (authenticated && tgView === 'tg-channel-mon') {
                    tgLoadMonitorStats();
                    const activeTab = document.querySelector('#tg-channel-mon-section [data-tgtab].active')?.dataset.tgtab;
                    if (activeTab === 'channels') tgLoadMonitoredChannels();
                    else if (activeTab === 'targets') tgLoadTargets();
                    else if (activeTab === 'live-feed') tgLoadLiveFeed();
                }
            };

            const checkAuthStatus = async () => {
                const request = ++tgAuthStatusRequest;



                try {



                    const res = await fetch('/api/tg/auth/status');



                    const d = await res.json();



                    if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);
                    if (request !== tgAuthStatusRequest) return;



                    const status = document.getElementById('tg-auth-status');
                    const connectedView = document.getElementById('tg-auth-connected-view');
                    const unauthView = document.getElementById('tg-auth-unauth-view');
                    const step1El = document.getElementById('tg-auth-step1');
                    const step2El = document.getElementById('tg-auth-step2');
                    const helpDetails = document.getElementById('tg-auth-help');
                    updateTgModeAuth(!!d.authenticated, false, d.mtproto_permitted !== false, d.mtproto_restriction || '');

                    const setFeedback = (msg, tone = '') => {
                        if (!status) return;
                        status.className = `tg-auth-feedback${tone ? ` is-${tone}` : ''}`;
                        if (!msg) {
                            status.hidden = true;
                            status.textContent = '';
                        } else {
                            status.hidden = false;
                            status.textContent = msg;
                        }
                    };

                    const setAuthStep = (step) => {
                        const ind1 = document.getElementById('tg-step-ind-1');
                        const ind2 = document.getElementById('tg-step-ind-2');
                        if (step1El) step1El.hidden = step !== 1;
                        if (step2El) step2El.hidden = step !== 2;
                        if (ind1) {
                            ind1.classList.toggle('is-active', step === 1);
                            ind1.classList.toggle('is-done', step === 2);
                        }
                        if (ind2) ind2.classList.toggle('is-active', step === 2);
                    };

                    const permitted = d.mtproto_permitted !== false;
                    const verifyBtn = document.getElementById('tg-auth-verify');
                    const resetBtn = document.getElementById('tg-auth-reset');
                    const confirmGroup = document.getElementById('tg-logout-confirm-group');
                    const sendCodeBtn = document.getElementById('tg-auth-send-code');
                    if (d.authenticated) {
                        setFeedback(permitted ? '' : (d.mtproto_restriction || 'Administrator role is required to manage shared Telegram authentication.'), permitted ? '' : 'info');
                        if (connectedView) connectedView.hidden = false;
                        if (unauthView) unauthView.hidden = true;
                        if (helpDetails) helpDetails.open = false;

                        const phoneEl = document.getElementById('tg-meta-phone');
                        const protoEl = document.getElementById('tg-meta-protocol');
                        const sessEl = document.getElementById('tg-meta-session');
                        const storageEl = document.getElementById('tg-meta-storage');
                        if (phoneEl) phoneEl.textContent = d.phone_masked || '—';
                        if (protoEl) protoEl.textContent = d.protocol || 'MTProto';
                        if (sessEl) sessEl.textContent = 'Configured';
                        if (storageEl) storageEl.textContent = `Session storage: ${d.storage || 'Local environment (.env)'}`;

                        if (verifyBtn) { verifyBtn.hidden = !permitted; verifyBtn.disabled = !permitted; }
                        if (resetBtn) { resetBtn.hidden = !permitted; resetBtn.disabled = !permitted; }
                        if (confirmGroup) confirmGroup.hidden = true;
                    } else {
                        setFeedback(permitted ? '' : (d.mtproto_restriction || 'Administrator role is required to configure shared Telegram authentication.'), permitted ? '' : 'info');
                        if (connectedView) connectedView.hidden = true;
                        if (unauthView) unauthView.hidden = !permitted;
                        if (sendCodeBtn) sendCodeBtn.disabled = !permitted;
                        if (helpDetails) helpDetails.open = false;
                        setAuthStep(1);
                    }
                } catch (e) {
                    if (request !== tgAuthStatusRequest) return;
                    updateTgModeAuth(false, true);
                    const status = document.getElementById('tg-auth-status');
                    if (status) {
                        status.hidden = false;
                        status.className = 'tg-auth-feedback is-error';
                        status.textContent = `Status check failed: ${e.message}`;
                    }
                }
            };

            window.checkAuthStatus = checkAuthStatus;

            // Bind Telegram Auth controls once (prevents duplicate listeners across status refreshes)
            let tgVerifyBusy = false;
            document.getElementById('tg-auth-verify')?.addEventListener('click', async () => {
                if (tgVerifyBusy) return;
                const btn = document.getElementById('tg-auth-verify');
                const fb = document.getElementById('tg-verify-feedback');
                const verifyMeta = document.getElementById('tg-meta-verify');
                const lastVerifiedEl = document.getElementById('tg-meta-last-verified');
                const badgeEl = document.getElementById('tg-acct-badge');
                const badgeText = document.getElementById('tg-acct-badge-text');
                const nameEl = document.getElementById('tg-acct-name');
                const subEl = document.getElementById('tg-acct-sub');
                const phoneEl = document.getElementById('tg-meta-phone');

                tgVerifyBusy = true;
                const origHtml = btn.innerHTML;
                btn.disabled = true;
                btn.innerHTML = '<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> <span>Testing…</span>';
                if (fb) {
                    fb.hidden = false;
                    fb.className = 'tg-verify-feedback';
                    fb.textContent = 'Connecting to Telegram MTProto servers…';
                }

                try {
                    const r = await fetch('/api/tg/auth/verify');
                    const vd = await r.json();
                    if (!r.ok) throw new Error(vd.detail || `HTTP ${r.status}`);

                    const displayName = vd.name || 'Telegram Account';
                    const handle = vd.username ? `@${vd.username}` : 'Verified MTProto session';
                    if (nameEl) nameEl.textContent = displayName;
                    if (subEl) subEl.textContent = handle;
                    if (vd.phone_masked && phoneEl) phoneEl.textContent = vd.phone_masked;
                    if (verifyMeta) {
                        verifyMeta.textContent = 'Verified';
                        verifyMeta.classList.add('is-ready');
                        verifyMeta.classList.remove('is-warn');
                    }
                    if (badgeEl) badgeEl.classList.add('is-configured');
                    if (badgeText) badgeText.textContent = 'Verified';
                    const ts = vd.verified_at ? new Date(vd.verified_at).toLocaleString() : new Date().toLocaleString();
                    if (lastVerifiedEl) lastVerifiedEl.textContent = `Last verified: ${ts}`;
                    if (fb) {
                        fb.hidden = false;
                        fb.className = 'tg-verify-feedback is-success';
                        fb.textContent = `Connection verified as ${displayName}${vd.username ? ` (@${vd.username})` : ''}.`;
                    }
                    showNotification(`Connected as ${displayName}${vd.username ? ` (@${vd.username})` : ''}`);
                } catch (err) {
                    if (verifyMeta) {
                        verifyMeta.textContent = 'Failed';
                        verifyMeta.classList.remove('is-ready');
                        verifyMeta.classList.add('is-warn');
                    }
                    if (badgeEl) badgeEl.classList.remove('is-configured');
                    if (badgeText) badgeText.textContent = 'Verification failed';
                    if (fb) {
                        fb.hidden = false;
                        fb.className = 'tg-verify-feedback is-error';
                        fb.textContent = `Verification failed: ${err.message}`;
                    }
                    showNotification(`Verification failed: ${err.message}`);
                } finally {
                    tgVerifyBusy = false;
                    btn.innerHTML = origHtml;
                    btn.disabled = false;
                }
            });

            // Two-step inline disconnect confirmation
            document.getElementById('tg-auth-reset')?.addEventListener('click', () => {
                const resetBtn = document.getElementById('tg-auth-reset');
                const confirmGroup = document.getElementById('tg-logout-confirm-group');
                if (resetBtn) resetBtn.hidden = true;
                if (confirmGroup) confirmGroup.hidden = false;
            });

            document.getElementById('tg-auth-reset-cancel')?.addEventListener('click', () => {
                const resetBtn = document.getElementById('tg-auth-reset');
                const confirmGroup = document.getElementById('tg-logout-confirm-group');
                if (resetBtn) resetBtn.hidden = false;
                if (confirmGroup) confirmGroup.hidden = true;
            });

            let tgLogoutBusy = false;
            document.getElementById('tg-auth-reset-confirm')?.addEventListener('click', async () => {
                if (tgLogoutBusy) return;
                const btn = document.getElementById('tg-auth-reset-confirm');
                const cancelBtn = document.getElementById('tg-auth-reset-cancel');
                tgLogoutBusy = true;
                const origText = btn.textContent;
                btn.disabled = true;
                if (cancelBtn) cancelBtn.disabled = true;
                btn.textContent = 'Disconnecting…';
                try {
                    const response = await fetch('/api/tg/auth/logout', { method: 'POST' });
                    const data = await response.json().catch(() => ({}));
                    if (!response.ok) throw new Error(data.detail || `HTTP ${response.status}`);
                    showNotification('Telegram account disconnected.');
                    // Reset cached verification UI fields
                    const verifyMeta = document.getElementById('tg-meta-verify');
                    const lastVerifiedEl = document.getElementById('tg-meta-last-verified');
                    const fb = document.getElementById('tg-verify-feedback');
                    const badgeEl = document.getElementById('tg-acct-badge');
                    const badgeText = document.getElementById('tg-acct-badge-text');
                    if (verifyMeta) { verifyMeta.textContent = 'Not verified'; verifyMeta.classList.remove('is-ready', 'is-warn'); }
                    if (lastVerifiedEl) lastVerifiedEl.textContent = 'Last verified: Never';
                    if (fb) { fb.hidden = true; fb.textContent = ''; }
                    if (badgeEl) badgeEl.classList.remove('is-configured');
                    if (badgeText) badgeText.textContent = 'Configured';
                    checkAuthStatus();
                } catch (err) {
                    showNotification(`Disconnect failed: ${err.message}`);
                } finally {
                    tgLogoutBusy = false;
                    btn.textContent = origText;
                    btn.disabled = false;
                    if (cancelBtn) cancelBtn.disabled = false;
                }
            });

            // Eye toggle for masked API Hash & 2FA password inside Telegram Auth
            document.getElementById('tg-auth-settings-view')?.addEventListener('click', (e) => {
                const eye = e.target.closest('.btn-toggle-key-mask');
                if (!eye) return;
                const wrap = eye.closest('.api-input-wrapper');
                const input = wrap ? wrap.querySelector('input') : null;
                if (!input) return;
                const show = input.type === 'password';
                input.type = show ? 'text' : 'password';
                eye.setAttribute('aria-pressed', String(show));
                const icon = eye.querySelector('.material-symbols-outlined');
                if (icon) icon.textContent = show ? 'visibility_off' : 'visibility';
            });

            document.getElementById('tg-auth-back')?.addEventListener('click', () => {
                const step1El = document.getElementById('tg-auth-step1');
                const step2El = document.getElementById('tg-auth-step2');
                const ind1 = document.getElementById('tg-step-ind-1');
                const ind2 = document.getElementById('tg-step-ind-2');
                if (step1El) step1El.hidden = false;
                if (step2El) step2El.hidden = true;
                if (ind1) { ind1.classList.add('is-active'); ind1.classList.remove('is-done'); }
                if (ind2) ind2.classList.remove('is-active');
                window.tgAuthNeedsPassword = false;
            });

            document.getElementById('tg-auth-send')?.addEventListener('click', async () => {
                const api_id = parseInt(document.getElementById('tg-auth-api-id').value, 10);
                const api_hash = document.getElementById('tg-auth-api-hash').value.trim();
                const phone = document.getElementById('tg-auth-phone').value.trim();
                const statusEl = document.getElementById('tg-auth-status');

                if (!api_id || !api_hash || !phone) {
                    if (statusEl) {
                        statusEl.hidden = false;
                        statusEl.className = 'tg-auth-feedback is-warn';
                        statusEl.textContent = 'Enter your API ID, API Hash, and phone number to request a login code.';
                    }
                    return;
                }

                const btn = document.getElementById('tg-auth-send');
                const origHtml = btn.innerHTML;
                btn.disabled = true;
                btn.innerHTML = '<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Sending code…';
                if (statusEl) {
                    statusEl.hidden = false;
                    statusEl.className = 'tg-auth-feedback';
                    statusEl.textContent = 'Contacting Telegram servers…';
                }

                try {
                    const res = await fetch('/api/tg/auth/send_code', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ api_id, api_hash, phone })
                    });
                    const d = await res.json();
                    if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);

                    window.tgAuthAttemptId = d.attempt_id;
                    window.tgAuthNeedsPassword = false;
                    if (statusEl) {
                        statusEl.hidden = false;
                        statusEl.className = 'tg-auth-feedback is-success';
                        statusEl.textContent = 'Login code sent. Check your Telegram app and enter the code below.';
                    }
                    const step1El = document.getElementById('tg-auth-step1');
                    const step2El = document.getElementById('tg-auth-step2');
                    const ind1 = document.getElementById('tg-step-ind-1');
                    const ind2 = document.getElementById('tg-step-ind-2');
                    if (step1El) step1El.hidden = true;
                    if (step2El) step2El.hidden = false;
                    if (ind1) { ind1.classList.remove('is-active'); ind1.classList.add('is-done'); }
                    if (ind2) ind2.classList.add('is-active');
                    showNotification('Login code sent to Telegram app.');
                } catch (e) {
                    if (statusEl) {
                        statusEl.hidden = false;
                        statusEl.className = 'tg-auth-feedback is-error';
                        statusEl.textContent = `Unable to send login code: ${e.message}`;
                    }
                    showNotification(`Send code failed: ${e.message}`);
                } finally {
                    btn.disabled = false;
                    btn.innerHTML = origHtml;
                }
            });

            document.getElementById('tg-auth-login')?.addEventListener('click', async () => {
                const code = document.getElementById('tg-auth-code').value.trim();
                const password = document.getElementById('tg-auth-password').value.trim();
                const statusEl = document.getElementById('tg-auth-status');

                if (!code && !window.tgAuthNeedsPassword) {
                    if (statusEl) {
                        statusEl.hidden = false;
                        statusEl.className = 'tg-auth-feedback is-warn';
                        statusEl.textContent = 'Enter the verification code sent to your Telegram app.';
                    }
                    return;
                }

                const btn = document.getElementById('tg-auth-login');
                const origHtml = btn.innerHTML;
                btn.disabled = true;
                btn.innerHTML = '<span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Verifying…';
                if (statusEl) {
                    statusEl.hidden = false;
                    statusEl.className = 'tg-auth-feedback';
                    statusEl.textContent = 'Verifying login credentials with Telegram…';
                }

                try {
                    const res = await fetch('/api/tg/auth/login', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ attempt_id: window.tgAuthAttemptId || '', code, password })
                    });
                    const d = await res.json();
                    if (!res.ok) throw new Error(d.detail || `HTTP ${res.status}`);

                    if (d.password_required) {
                        window.tgAuthNeedsPassword = true;
                        if (statusEl) {
                            statusEl.hidden = false;
                            statusEl.className = 'tg-auth-feedback is-warn';
                            statusEl.textContent = 'Two-step verification is enabled on this account. Enter your 2FA password and click Verify & Connect.';
                        }
                        showNotification('Two-step verification password required.');
                        return;
                    }

                    showNotification('Telegram account connected.');
                    window.tgAuthAttemptId = '';
                    window.tgAuthNeedsPassword = false;
                    document.getElementById('tg-auth-code').value = '';
                    document.getElementById('tg-auth-password').value = '';
                    document.getElementById('tg-auth-api-hash').value = '';
                    checkAuthStatus();
                } catch (e) {
                    if (statusEl) {
                        statusEl.hidden = false;
                        statusEl.className = 'tg-auth-feedback is-error';
                        statusEl.textContent = `Verification failed: ${e.message}`;
                    }
                    showNotification(`Login failed: ${e.message}`);
                } finally {
                    btn.disabled = false;
                    btn.innerHTML = origHtml;
                }
            });











            checkAuthStatus();







            document.getElementById('tg-info-get').addEventListener('click', async () => {



                const token = document.getElementById('tg-info-token').value.trim();



                const resultsDiv = document.getElementById('tg-info-results');



                if (!token) {



                    resultsDiv.innerHTML = '<div class="error-card"><span class="material-symbols-outlined" aria-hidden="true">warning</span> Please enter a bot token.</div>';



                    return;



                }







                resultsDiv.innerHTML = '<div style="color:var(--text-muted); font-size:0.9rem;"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span> Fetching bot info...</div>';



                try {



                    const res = await fetch('/api/tg/info', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ token })
                    });



                    const data = await res.json();



                    if (!res.ok) {
                        throw new Error(data.detail || `HTTP ${res.status}`);
                    }







                    if (!data.ok) {



                        resultsDiv.innerHTML = `<div class="error-card"><span class="material-symbols-outlined" aria-hidden="true">warning</span> Error: ${esc(data.description || 'Failed to fetch bot info')}</div>`;



                        return;



                    }







                    const b = data.result;



                    document.getElementById('tg-info-token').value = '';



                    const propsHtml = Object.entries(b)
                        .filter(([key]) => key !== 'first_name' && key !== 'username')
                        .map(([key, value]) => {
                            const display = value !== null && typeof value === 'object' ? JSON.stringify(value) : String(value);
                            const valueClass = typeof value === 'boolean' ? (value ? ' is-true' : ' is-false') : '';
                            return `<div class="tg-info-property"><dt>${esc(key)}</dt><dd class="tg-info-value${valueClass}">${esc(display)}</dd></div>`;
                        }).join('');

                    resultsDiv.innerHTML = `
                        <div class="tg-info-result">
                            <div class="tg-info-result-head">
                                <div><span class="tg-info-result-label">BOT DETAILS</span>
                                    <h3>${esc(b.first_name || 'Bot')}</h3>
                                    <span class="tg-info-username">${b.username ? '@' + esc(b.username) : 'Username unavailable'}</span>
                                </div>
                            </div>
                            <dl class="tg-info-properties">${propsHtml}</dl>
                        </div>`;



                } catch (err) {



                    resultsDiv.innerHTML = `<div class="error-card"><span class="material-symbols-outlined" aria-hidden="true">warning</span> Unable to fetch bot info: ${esc(err.message)}</div>`;



                }



            });



            document.getElementById('tg-info-token').addEventListener('keydown', (e) => {



                if (e.key === 'Enter') document.getElementById('tg-info-get').click();



            });



            document.addEventListener('click', (e) => {



                const act = e.target.closest('[data-tg-bot-action]');



                if (act) {



                    e.preventDefault();



                    tgBotAction(act.dataset.botId, act.dataset.tgBotAction);



                    return;



                }



                if (e.target.closest('.tg-tok-reveal')) {



                    e.preventDefault();



                    const btn = e.target.closest('.tg-tok-reveal');



                    const row = document.querySelector(`.tg-tok[data-tgkey="${CSS.escape(btn.dataset.tgkey || '')}"]`);



                    if (row) {



                        const masked = row.dataset.masked === '1';



                        row.textContent = masked ? (row.dataset.full || '') : tgMask(row.dataset.full || '');



                        row.dataset.masked = masked ? '0' : '1';



                        btn.textContent = masked ? 'Hide' : 'Reveal';



                    }



                    return;



                }



                if (e.target.closest('.tg-tok-copy')) {



                    e.preventDefault();



                    const btn = e.target.closest('.tg-tok-copy');



                    const row = document.querySelector(`.tg-tok[data-tgkey="${CSS.escape(btn.dataset.tgkey || '')}"]`);



                    tgCopyToken(row ? row.dataset.full : '', btn);



                    return;



                }



                if (e.target.closest('.tg-tok-use')) {



                    e.preventDefault();



                    const btn = e.target.closest('.tg-tok-use');



                    tgUseInDumpMessages(btn.dataset.token || '', btn.dataset.chat || '');



                    return;



                }



                if (e.target.closest('.tg-art-validate')) {



                    e.preventDefault();



                    const [group, index] = (e.target.closest('.tg-art-validate').dataset.artKey || ':').split(':');



                    tgValidateArtifact(group, parseInt(index || '0', 10));



                    return;



                }




            });



        }



        const resolvedView = tab === 'tg-invest' ? (tgToolkitSubtab || 'tg-invest') : (tab || 'tg-invest');
        tgShowView(resolvedView);



    }







    // ---------------- Lookup history (storage and page are in ioc-history.js) ----------------
    window.saveHistory = window.IocHistory.save;
    window.openHistoryPane = () => window.IocHistory.open(currentTab);

    const openLookupTab = type => {
        if (['hash', 'domain', 'ip', 'url', 'keyword'].includes(type)) switchToIocSearch(type);
        else document.querySelector(`.nav-item[data-tab="${type}"]`)?.click();
    };
    window.IocHistory.init({
        /** Shows a saved lookup. No provider is queried. */
        view(item) {
            openLookupTab(item.type);
            setTimeout(() => { // the page switch finishes first
                inputField.value = item.q;
                updateIocTabUI();
                cancelIocRun(activeIocRun);
                currentResults = item.data;
                resultsContainer.innerHTML = '';
                detachResultsNavigationObserver();
                activeSourceTabs.clear();
                document.querySelector('.ioc-source-picker').open = false;
                (Array.isArray(item.data) ? item.data : [item.data]).forEach((result, index) => {
                    if (!result || typeof result !== 'object') return;
                    restoreIocLookup(result, index, item, item.type);
                });
                restoreResultsNavigation(false);
                saveCurrentTabState();
            }, 100);
        },
        /** Starts a new lookup with the sources that are selected now. */
        rerun(item) {
            openLookupTab(item.type);
            setTimeout(() => {
                inputField.value = item.q;
                updateIocTabUI();
                performSearch();
            }, 150);
        }
    });



    // =========================================================================



    // MANTIS Cyber HUD Homepage Engine (Banner Theme)



    // =========================================================================







    let homeGlobeAnimId = null;



    let homeCanvasAnimId = null;



    let homeInteractionsBound = false;







    function showHomePage() {



        if (!currentViewIsAuxiliary) saveCurrentTabState();



        currentViewIsAuxiliary = true;



        currentTab = 'home';



        setActiveNavigation('home');



        saveNavState('home');







        // By default sidebar is hidden on homepage



        const sb = document.getElementById('sidebar');



        if (sb) sb.classList.add('collapsed');



        syncSidebarRevealButton();







        if (settingsBtn) settingsBtn.classList.remove('active');



        if (settingsFooter) settingsFooter.classList.remove('settings-expanded');



        if (settingsView) settingsView.style.display = 'none';







        if (searchContainer) searchContainer.style.display = 'none';



        if (sourceSelectorPanel) sourceSelectorPanel.style.display = 'none';



        if (resultsContainer) resultsContainer.style.display = 'none';



        if (headerActions) headerActions.style.display = 'none';







        const contentHeader = document.querySelector('.content-header');



        if (contentHeader) contentHeader.style.display = 'none';



        hideResultsNavigation();



        hideAuxiliaryPanes();







        const homePane = document.getElementById('mantis-home-pane');



        if (homePane) {



            homePane.style.display = 'flex';



            initHomeInteractions();



            startHomeCanvas();



            startHomeGlobe();



        }



    }



    window.showHomePage = showHomePage;
    document.getElementById('sidebar-logo-hero')?.addEventListener('click', showHomePage);







    function startHomeGlobe() {



        const canvas = document.getElementById('m-globe-canvas');



        const stage = document.getElementById('m-globe-stage');



        const homePane = document.getElementById('mantis-home-pane');



        if (!canvas || !stage) return;







        if (homeGlobeAnimId) {



            cancelAnimationFrame(homeGlobeAnimId);



            homeGlobeAnimId = null;



        }







        const ctx = canvas.getContext('2d');



        const dpr = window.devicePixelRatio || 1;



        const width = 280;



        const height = 280;



        canvas.width = width * dpr;



        canvas.height = height * dpr;



        ctx.scale(dpr, dpr);







        const cx = width / 2;



        const cy = height / 2;



        const radius = 95;







        // Generate sphere points



        const points = [];



        const latSteps = [-70, -50, -30, -10, 10, 30, 50, 70];



        latSteps.forEach(lat => {



            const phi = (lat * Math.PI) / 180;



            const rLat = radius * Math.cos(phi);



            const yVal = radius * Math.sin(phi);



            const count = Math.max(12, Math.floor(26 * Math.cos(phi)));



            for (let i = 0; i < count; i++) {



                const theta = (i * 2 * Math.PI) / count;



                points.push({



                    x: rLat * Math.sin(theta),



                    y: yVal,



                    z: rLat * Math.cos(theta),



                    baseLat: lat,



                    baseTheta: theta



                });



            }



        });







        // Specific threat telemetry alert nodes (global cyber hubs)



        const threatNodes = [



            { lat: 40, lon: -74, name: 'NYC-NODE' },



            { lat: 51, lon: 0, name: 'LDN-NODE' },



            { lat: 35, lon: 139, name: 'TYO-NODE' },



            { lat: 1.3, lon: 103.8, name: 'SGP-NODE' },



            { lat: -33.8, lon: 151.2, name: 'SYD-NODE' },



            { lat: -23.5, lon: -46.6, name: 'SAO-NODE' }



        ].map(n => {



            const phi = (n.lat * Math.PI) / 180;



            const theta = (n.lon * Math.PI) / 180;



            return {



                x: radius * Math.cos(phi) * Math.sin(theta),



                y: radius * Math.sin(phi),



                z: radius * Math.cos(phi) * Math.cos(theta),



                name: n.name,



                pulse: Math.random() * Math.PI * 2



            };



        });







        let rotX = 0.2;



        let rotY = 0;



        let targetRotX = 0.2;



        let isHovered = false;



        let isDragging = false;



        let lastMouseX = 0;



        let lastMouseY = 0;







        stage.onmouseenter = () => { isHovered = true; };



        stage.onmouseleave = () => { isHovered = false; isDragging = false; targetRotX = 0.2; };







        stage.onmousedown = (e) => {



            isDragging = true;



            lastMouseX = e.clientX;



            lastMouseY = e.clientY;



        };







        window.addEventListener('mouseup', () => { isDragging = false; });



        window.addEventListener('mousemove', (e) => {



            if (isDragging) {



                const dx = e.clientX - lastMouseX;



                const dy = e.clientY - lastMouseY;



                rotY += dx * 0.01;



                rotX += dy * 0.01;



                lastMouseX = e.clientX;



                lastMouseY = e.clientY;



            } else if (isHovered) {



                const rect = stage.getBoundingClientRect();



                const my = e.clientY - (rect.top + rect.height / 2);



                targetRotX = (my / rect.height) * 0.5;



            }



        });







        let orbitBlipAngle = 0;







        function renderGlobe() {



            if (!homePane || homePane.style.display === 'none') {



                homeGlobeAnimId = null;



                return;



            }







            if (!isDragging) {



                rotY += isHovered ? 0.009 : 0.005;



                rotX += (targetRotX - rotX) * 0.05;



            }



            orbitBlipAngle += 0.035;







            ctx.clearRect(0, 0, width, height);







            // Center glow aura behind globe



            const aura = ctx.createRadialGradient(cx, cy, 20, cx, cy, radius * 1.35);



            aura.addColorStop(0, 'rgba(255, 204, 0, 0.12)');



            aura.addColorStop(0.6, 'rgba(255, 204, 0, 0.03)');



            aura.addColorStop(1, 'transparent');



            ctx.fillStyle = aura;



            ctx.beginPath();



            ctx.arc(cx, cy, radius * 1.35, 0, Math.PI * 2);



            ctx.fill();







            // Transform 3D rotation matrix



            const cosX = Math.cos(rotX);



            const sinX = Math.sin(rotX);



            const cosY = Math.cos(rotY);



            const sinY = Math.sin(rotY);







            function project(pt) {



                const x1 = pt.x * cosY + pt.z * sinY;



                const z1 = -pt.x * sinY + pt.z * cosY;



                const y2 = pt.y * cosX - z1 * sinX;



                const z2 = pt.y * sinX + z1 * cosX;







                const fov = 300;



                const scale = fov / (fov + z2);



                return {



                    x: cx + x1 * scale,



                    y: cy - y2 * scale,



                    z: z2,



                    scale: scale



                };



            }







            // Draw outer wireframe sphere outline



            ctx.strokeStyle = 'rgba(255, 204, 0, 0.14)';



            ctx.lineWidth = 1;



            ctx.beginPath();



            ctx.arc(cx, cy, radius, 0, Math.PI * 2);



            ctx.stroke();







            // Draw Orbiting Ring tilted



            ctx.strokeStyle = 'rgba(56, 189, 248, 0.22)';



            ctx.setLineDash([4, 4]);



            ctx.beginPath();



            ctx.ellipse(cx, cy, radius * 1.25, radius * 0.45, -0.4, 0, Math.PI * 2);



            ctx.stroke();



            ctx.setLineDash([]);







            // Orbiting photon blip



            const blipX = cx + Math.cos(orbitBlipAngle) * radius * 1.25 * Math.cos(-0.4) - Math.sin(orbitBlipAngle) * radius * 0.45 * Math.sin(-0.4);



            const blipY = cy + Math.cos(orbitBlipAngle) * radius * 1.25 * Math.sin(-0.4) + Math.sin(orbitBlipAngle) * radius * 0.45 * Math.cos(-0.4);



            ctx.fillStyle = '#38bdf8';



            ctx.shadowColor = '#38bdf8';



            ctx.shadowBlur = 8;



            ctx.beginPath();



            ctx.arc(blipX, blipY, 3, 0, Math.PI * 2);



            ctx.fill();



            ctx.shadowBlur = 0;







            // Project and sort points by Z



            const projectedPoints = points.map(pt => project(pt)).sort((a, b) => a.z - b.z);







            // Draw points



            for (let i = 0; i < projectedPoints.length; i++) {



                const p = projectedPoints[i];



                const isFront = p.z > -radius * 0.1;



                const alpha = isFront ? Math.min(1, 0.35 + (p.z / radius) * 0.6) : 0.1;



                const dotSize = isFront ? (1.5 * p.scale) : 0.8;







                ctx.fillStyle = isFront ? `rgba(255, 204, 0, ${alpha.toFixed(2)})` : `rgba(255, 255, 255, ${alpha.toFixed(2)})`;



                ctx.beginPath();



                ctx.arc(p.x, p.y, Math.max(0.6, dotSize), 0, Math.PI * 2);



                ctx.fill();



            }







            // Draw Threat Alert Nodes (pulsing)



            threatNodes.forEach(tn => {



                tn.pulse += 0.05;



                const p = project(tn);



                if (p.z > -radius * 0.2) {



                    const pulseRadius = 3 + Math.sin(tn.pulse) * 2.5;



                    const ringRadius = 6 + Math.sin(tn.pulse) * 4;







                    // Outer pulse ring



                    ctx.strokeStyle = `rgba(255, 204, 0, ${(0.6 - Math.sin(tn.pulse) * 0.25).toFixed(2)})`;



                    ctx.lineWidth = 1.2;



                    ctx.beginPath();



                    ctx.arc(p.x, p.y, ringRadius, 0, Math.PI * 2);



                    ctx.stroke();







                    // Center solid amber node



                    ctx.fillStyle = '#ffcc00';



                    ctx.shadowColor = '#ffcc00';



                    ctx.shadowBlur = 10;



                    ctx.beginPath();



                    ctx.arc(p.x, p.y, pulseRadius, 0, Math.PI * 2);



                    ctx.fill();



                    ctx.shadowBlur = 0;



                }



            });







            homeGlobeAnimId = requestAnimationFrame(renderGlobe);



        }







        renderGlobe();



    }







    function startHomeCanvas() {



        const canvas = document.getElementById('m-home-canvas');



        const homePane = document.getElementById('mantis-home-pane');



        if (!canvas) return;







        if (homeCanvasAnimId) {



            cancelAnimationFrame(homeCanvasAnimId);



            homeCanvasAnimId = null;



        }







        const ctx = canvas.getContext('2d');



        const dpr = window.devicePixelRatio || 1;







        function resize() {



            canvas.width = canvas.clientWidth * dpr;



            canvas.height = canvas.clientHeight * dpr;



            ctx.scale(dpr, dpr);



        }



        resize();







        // Particles



        const particles = [];



        const count = 35;



        for (let i = 0; i < count; i++) {



            particles.push({



                x: Math.random() * canvas.clientWidth,



                y: Math.random() * canvas.clientHeight,



                vx: (Math.random() - 0.5) * 0.25,



                vy: -Math.random() * 0.35 - 0.1,



                size: Math.random() * 1.5 + 0.5,



                alpha: Math.random() * 0.5 + 0.2



            });



        }







        function renderCanvas() {



            if (!homePane || homePane.style.display === 'none') {



                homeCanvasAnimId = null;



                return;



            }







            const w = canvas.clientWidth;



            const h = canvas.clientHeight;



            ctx.clearRect(0, 0, w, h);







            // Draw grid crosshairs at 60px intervals



            const gridSize = 60;



            ctx.fillStyle = 'rgba(255, 204, 0, 0.05)';



            ctx.font = '8px monospace';



            ctx.textAlign = 'center';



            ctx.textBaseline = 'middle';



            for (let x = gridSize; x < w; x += gridSize) {



                for (let y = gridSize; y < h; y += gridSize) {



                    ctx.fillText('+', x, y);



                }



            }







            // Draw drifting particles



            particles.forEach(p => {



                p.x += p.vx;



                p.y += p.vy;



                if (p.y < 0) {



                    p.y = h;



                    p.x = Math.random() * w;



                }



                if (p.x < 0) p.x = w;



                if (p.x > w) p.x = 0;







                ctx.fillStyle = `rgba(255, 204, 0, ${p.alpha})`;



                ctx.beginPath();



                ctx.arc(p.x, p.y, p.size, 0, Math.PI * 2);



                ctx.fill();



            });







            homeCanvasAnimId = requestAnimationFrame(renderCanvas);



        }







        renderCanvas();



    }







    function initHomeInteractions() {



        if (homeInteractionsBound) return;



        homeInteractionsBound = true;







        const hud = document.getElementById('m-home-hud');



        const glow = document.getElementById('m-home-cursor-glow');



        const coords = document.getElementById('m-hud-coords');



        const clock = document.getElementById('m-hud-clock');



        const radar = document.getElementById('m-radar-wrap');



        const quickInput = document.getElementById('m-home-quick-input');



        const quickSubmit = document.getElementById('m-home-quick-submit');







        // Clock



        function updateClock() {



            if (clock) {



                const now = new Date();



                clock.textContent = now.toISOString().substring(11, 19) + ' UTC';



            }



        }



        updateClock();



        setInterval(updateClock, 1000);







        // Mouse Tracking Parallax and Grid Coordinates



        if (hud) {



            hud.addEventListener('mousemove', (e) => {



                const rect = hud.getBoundingClientRect();



                const x = e.clientX - rect.left;



                const y = e.clientY - rect.top;







                if (glow) {



                    glow.style.left = `${x}px`;



                    glow.style.top = `${y}px`;



                }







                if (coords) {



                    coords.textContent = `SEC_GRID: [${(x / 10).toFixed(2)}, ${(y / 10).toFixed(2)}]`;



                }







                if (radar) {



                    const rRect = radar.getBoundingClientRect();



                    const cx = rRect.left + rRect.width / 2;



                    const cy = rRect.top + rRect.height / 2;



                    const tiltX = ((e.clientY - cy) / (window.innerHeight / 2)) * -12;



                    const tiltY = ((e.clientX - cx) / (window.innerWidth / 2)) * 12;



                    radar.style.transform = `perspective(800px) rotateX(${tiltX.toFixed(2)}deg) rotateY(${tiltY.toFixed(2)}deg)`;



                }



            });







            hud.addEventListener('mouseleave', () => {



                if (radar) {



                    radar.style.transform = 'perspective(800px) rotateX(0deg) rotateY(0deg)';



                }



            });



        }







        // Mantis word click in center reticle -> Automatically open sidebar menu and open IOC search



        const enterBtn = document.getElementById('m-home-enter-btn');



        if (enterBtn) {



            enterBtn.addEventListener('click', (e) => {



                e.preventDefault();



                const sb = document.getElementById('sidebar');



                if (sb) sb.classList.remove('collapsed');



                const revealBtn = document.getElementById('toggle-sidebar-reveal');



                if (revealBtn) revealBtn.style.display = 'none';



                switchToIocSearch('auto');



            });



        }







        // Floating burger menu toggle on Home HUD



        const homeBurgerBtn = document.getElementById('m-home-sidebar-toggle');



        if (homeBurgerBtn) {



            homeBurgerBtn.addEventListener('click', (e) => {



                e.stopPropagation();



                const sb = document.getElementById('sidebar');



                if (sb) {



                    sb.classList.toggle('collapsed');



                }



                syncSidebarRevealButton();



            });



        }



    }







    // Restore the sidebar selection after refresh / direct navigation.



    // Runs last so every tab initializer above is ready. Defaults



    // (Hash Lookup) remain when nothing was stored.



    restoreNavState();



});




/**
 * MANTIS Sidebar Navigation — Google AI Studio Inspired Redesign
 *
 * Moves existing #sidebar nodes (preserving node identity and all app.js click
 * handlers, data-tab attributes, permissions, and counters) into a predictable,
 * collapsible left navigation rail organized into logical workflow sections,
 * using self-hosted Material Symbols Outlined iconography.
 */
(function () {
    'use strict';

    const STORAGE_KEY = 'mantis_sidebar_collapsed';
    const RESPONSIVE_COLLAPSE_PX = 1120;
    const MOBILE_BREAKPOINT_PX = 700;

    // Logical workflow sections (preserving all internal IDs, routes, and permissions)
    const SECTIONS = [
        {
            id: 'investigation',
            label: 'Investigation',
            items: [
                {
                    id: 'ioc',
                    label: 'IOC Search',
                    icon: 'search',
                    tabs: ['ioc-search', 'history'],
                },
                {
                    id: 'infra',
                    label: 'C2 & Infrastructure',
                    icon: 'lan',
                    tabs: ['infra', 'opendir', 'c2-hunting-catalog', 'exposure-monitor', 'data-feeds', 'infra-history'],
                },
                {
                    id: 'ti-cases',
                    label: 'Case Manager',
                    icon: 'folder_managed',
                    tabs: ['ti-cases'],
                    direct: true,
                },
                {
                    id: 'aem',
                    label: 'Exposure Management',
                    icon: 'security',
                    tabs: ['aem'],
                    direct: true,
                },
            ],
        },
        {
            id: 'threat-intelligence',
            label: 'Threat Intelligence',
            items: [
                {
                    id: 'threat-intel',
                    label: 'Threat Intelligence',
                    icon: 'radar',
                    tabs: ['todays-intel', 'ransom-overview', 'cti', 'intel-reports', 'poc-index', 'aof-intel', 'osv-malicious'],
                },
                {
                    id: 'threat',
                    label: 'Knowledge Base',
                    icon: 'menu_book',
                    tabs: ['ta', 'mwtools'],
                },
                {
                    id: 'monitor',
                    label: 'Threat Monitoring',
                    icon: 'monitoring',
                    tabs: ['x-monitor', 'breach-watcher', 'tg-channel-mon'],
                },
            ],
        },
        {
            id: 'analysis-detection',
            label: 'Analysis & Detection',
            items: [
                {
                    id: 'lab',
                    label: 'Malware Lab',
                    icon: 'science',
                    tabs: ['binary-lab', 'binary-reversing', 'malware-db', 'samples-downloader', 'similarity-dashboard'],
                },
                {
                    id: 'hunting-detection',
                    label: 'Hunting & Detection',
                    icon: 'track_changes',
                    tabs: ['hunting-library', 'sigma-rules', 'yara-explorer'],
                },
                {
                    id: 'credential-stealer',
                    label: 'Stealer Intelligence',
                    icon: 'key',
                    tabs: ['credential-stealer'],
                    direct: true,
                },
            ],
        },
        {
            id: 'specialized-tools',
            label: 'Specialized Tools',
            items: [
                {
                    id: 'telegram',
                    label: 'Telegram Toolkit',
                    icon: 'send',
                    tabs: ['tg-invest'],
                    direct: true,
                },
                {
                    id: 'discord-c2',
                    label: 'Discord Intelligence',
                    icon: 'forum',
                    tabs: ['discord-c2-dump'],
                    direct: true,
                },
                {
                    id: 'drawer',
                    label: 'Visualization Tools',
                    icon: 'schema',
                    tabs: ['diagram-draw', 'flowchart-draw', 'mindmap-draw', 'mapchart-draw', 'mermaid-draw', 'chart-creator', 'markdown-draw'],
                },
            ],
        },
        {
            id: 'system',
            label: 'System',
            items: [
                {
                    id: 'api-endpoints',
                    label: 'API Reference',
                    icon: 'api',
                    tabs: ['api-endpoints'],
                    direct: true,
                },
                {
                    id: 'settings',
                    label: 'Settings',
                    icon: 'settings',
                    isSettingsFooter: true,
                },
            ],
        },
    ];

    // Material Symbols Outlined mapping for every nested item (no mixed icon families)
    const TAB_ICONS = {
        'ioc-search': 'search',
        'history': 'history',
        'infra': 'my_location',
        'opendir': 'folder_open',
        'c2-hunting-catalog': 'menu_book',
        'exposure-monitor': 'sensors',
        'data-feeds': 'rss_feed',
        'aem': 'security',
        'infra-history': 'history',
        'todays-intel': 'wb_sunny',
        'ransom-overview': 'warning',
        'cti': 'article',
        'intel-reports': 'public',
        'poc-index': 'shield',
        'aof-intel': 'smart_toy',
        'osv-malicious': 'inventory_2',
        'ta': 'person_search',
        'mwtools': 'bug_report',
        'x-monitor': 'tag',
        'breach-watcher': 'admin_panel_settings',
        'tg-channel-mon': 'sensors',
        'binary-lab': 'memory',
        'binary-reversing': 'code',
        'malware-db': 'database',
        'samples-downloader': 'download',
        'sigma-rules': 'layers',
        'similarity-dashboard': 'fingerprint',
        'hunting-library': 'target',
        'yara-explorer': 'verified_user',
        'tg-info': 'send',
        'tg-invest': 'send',
        'diagram-draw': 'account_tree',
        'flowchart-draw': 'schema',
        'mindmap-draw': 'hub',
        'mapchart-draw': 'public',
        'chart-creator': 'bar_chart',
        'mermaid-draw': 'account_tree',
        'markdown-draw': 'description',
        'tg-auth-settings': 'verified_user',
    };

    const SETTINGS_ICONS = {
        'api': 'vpn_key',
        'github': 'code',
        'ai': 'auto_awesome',
        'agentic-ai': 'smart_toy',
        'deployment': 'dns',
        'analysis-tools': 'build',
        'users': 'group',
        'tg-auth-settings': 'verified_user',
    };

    // Single source of truth for concise 1-sentence page header descriptions (10-20 words)
    const TAB_DESCRIPTIONS = {
        'ioc-search': 'Investigate indicators of compromise across multiple threat intelligence sources.',
        'history': 'Review previous IOC lookups and their saved enrichment results.',
        'infra': 'Search infrastructure indicators and fingerprints across supported intelligence providers.',
        'opendir': 'Find reported open directories and collect evidence from approved local folders.',
        'c2-hunting-catalog': 'Browse curated infrastructure queries and fingerprints across supported search engines.',
        'exposure-monitor': 'Monitor observed command-and-control infrastructure and exposed offensive tooling.',
        'data-feeds': 'Manage threat reputation feeds and download cached indicator datasets.',
        'infra-history': 'Open your earlier Infra Search investigations again, without new provider requests.',
        'ti-cases': 'Manage investigations, evidence and intelligence findings.',
        'aem': 'The assets of an organization, what is exposed, and which threats concern it.',
        'todays-intel': 'Review recent threat intelligence, exploited vulnerabilities, ransomware activity, and emerging threats.',
        'ransom-overview': 'Monitor global ransomware groups, claimed victims, extortion trends, and leak sites.',
        'cti': 'Explore collected threat intelligence articles and extracted campaign indicators.',
        'intel-reports': 'Review country and industry threat intelligence reports and sector trends.',
        'poc-index': 'Explore CVEs, proof-of-concept exploits, and known exploited vulnerabilities.',
        'aof-intel': 'Explore offensive AI frameworks, their infrastructure, indicators, research, and detections.',
        'osv-malicious': 'Investigate malicious open-source packages and supply-chain advisories from OSV.',
        'ta': 'Explore threat actor profiles, aliases, attribution clusters, and tracked activity groups.',
        'mwtools': 'Browse curated malware families, offensive tools, and Malpedia reference entries.',
        'x-monitor': 'Follow public X accounts and review their posts in one timeline.',
        'breach-watcher': 'Follow public breach reports and check whether a value appears in known breach data.',
        'tg-channel-mon': 'Follow Telegram channels and see which messages mention your targets.',
        'binary-lab': 'Analyze a binary and produce an evidence-backed malware analysis report.',
        'binary-reversing': 'Standalone reverse engineering utilities: manual Binary Reversing, AI Workspace Exporter, and IDA Database Enrichment.',
        'malware-db': 'Browse, search, and manage locally stored malware samples and metadata.',
        'samples-downloader': 'Retrieve malware samples from supported repositories for analysis in an isolated environment.',
        'similarity-dashboard': 'Compare malware families, structural features, and artifact similarity clusters.',
        'hunting-library': 'Search curated threat hunting queries, detection hypotheses, and reference repositories.',
        'sigma-rules': 'Search, inspect, and filter community and custom Sigma detection rules.',
        'sigma-stats': 'Review Sigma rule coverage, repository health, and log source distribution.',
        'sigma-emerging': 'Track newly added Sigma detection rules targeting emerging threats.',
        'sigma-mitre': 'Explore Sigma detection coverage mapped across the MITRE ATT&CK matrix.',
        'sigma-convert': 'Convert Sigma detection rules into SIEM and EDR query languages.',
        'sigma-manager': 'Manage Sigma rule repositories, custom rules, and synchronization schedules.',
        'yara-explorer': 'Search, filter, and inspect compiled YARA rules across curated repositories.',
        'yara-scanner': 'Scan files and sample folders against compiled YARA detection collections.',
        'yara-workbench': 'Author, validate, and test custom YARA rules against target files.',
        'credential-stealer': 'Investigate credential exposure, analyze authorized stealer log evidence, and monitor affected assets.',
        'tg-info': 'Dump authorized Telegram channel or bot messages and look up Telegram bot metadata in one workspace.',
        'tg-invest': 'Dump authorized Telegram channel or bot messages and look up Telegram bot metadata in one workspace.',
        'discord-c2-dump': 'Archive and inspect Discord channel evidence and command-and-control artifacts.',
        'diagram-draw': 'Create technical architecture and threat investigation diagrams on an interactive canvas.',
        'flowchart-draw': 'Build structured attack-path and investigation workflow flowcharts.',
        'mindmap-draw': 'Map threat hypotheses, adversary relationships, and investigation notes visually.',
        'mapchart-draw': 'Visualize geographic threat activity and regional targeting on world maps.',
        'chart-creator': 'Build structured charts and metrics visualizations for intelligence reports.',
        'mermaid-draw': 'Author and preview Mermaid diagrams for threat reporting and documentation.',
        'markdown-draw': 'Draft, preview, and export formatted Markdown threat intelligence reports.',
        'api-endpoints': 'Browse live HTTP API endpoints for SOAR playbooks, automation, and AI agents.',
        'tg-auth-settings': 'Manage the Telegram account session used for channel monitoring and message dumps.',
    };

    const SETTINGS_DESCRIPTIONS = {
        'api': 'Configure and manage external threat intelligence provider credentials.',
        'github': 'Manage GitHub repositories used for threat intelligence discovery and keyword hunting.',
        'ai': 'Configure the AI provider and model used for investigations, CTI briefs, YARA assistance, reports and Malware Analysis.',
        'agentic-ai': 'Experimental. Connect an optional Hermes Agent and check whether MANTIS can use it.',
        'deployment': 'See how this server runs and manage the files that the team shares.',
        'analysis-tools': 'Install, connect and verify the engines that the Malware Lab uses on this computer.',
        'users': 'Manage team accounts and access permissions.',
        'tg-auth-settings': 'Manage the Telegram account session used for channel monitoring and message dumps.',
    };

    function resolveTabDescription(tabId) {
        if (!tabId) return '';
        if (TAB_DESCRIPTIONS[tabId]) return TAB_DESCRIPTIONS[tabId];
        if (tabId.startsWith('ransom-')) return TAB_DESCRIPTIONS['ransom-overview'];
        if (tabId.startsWith('similarity-')) return TAB_DESCRIPTIONS['similarity-dashboard'];
        return '';
    }

    function resolveSettingsDescription(sectionId) {
        if (!sectionId) return '';
        return SETTINGS_DESCRIPTIONS[sectionId] || TAB_DESCRIPTIONS[sectionId] || '';
    }

    // Build single-source lookup for all tabs (direct modules, subtabs, and prefix families)
    const DIRECT_TAB_ICONS = {};
    SECTIONS.forEach((sec) => {
        sec.items.forEach((item) => {
            if (item.direct && Array.isArray(item.tabs)) {
                item.tabs.forEach((t) => { DIRECT_TAB_ICONS[t] = item.icon; });
            }
        });
    });

    function resolveTabIcon(tabId) {
        if (!tabId) return 'search';
        if (TAB_ICONS[tabId]) return TAB_ICONS[tabId];
        if (DIRECT_TAB_ICONS[tabId]) return DIRECT_TAB_ICONS[tabId];
        if (tabId.startsWith('sigma-')) return TAB_ICONS['sigma-rules'];
        if (tabId.startsWith('yara-')) return TAB_ICONS['yara-explorer'];
        if (tabId.startsWith('ransom-')) return TAB_ICONS['ransom-overview'];
        if (tabId.startsWith('similarity-')) return TAB_ICONS['similarity-dashboard'];
        return 'api';
    }

    function resolveSettingsIcon(sectionId) {
        if (!sectionId) return 'settings';
        return SETTINGS_ICONS[sectionId] || TAB_ICONS[sectionId] || 'settings';
    }

    function renderHeaderIcon(symbol) {
        const sym = symbol || 'api';
        return `<span class="material-symbols-outlined page-header-icon" aria-hidden="true">${sym}</span>`;
    }

    function hydrateStaticHeaderIcons() {
        document.querySelectorAll('[data-nav-icon-settings]').forEach((el) => {
            const sym = resolveSettingsIcon(el.getAttribute('data-nav-icon-settings'));
            if (el.textContent !== sym) el.textContent = sym;
        });
        document.querySelectorAll('[data-nav-icon-tab]').forEach((el) => {
            const sym = resolveTabIcon(el.getAttribute('data-nav-icon-tab'));
            if (el.textContent !== sym) el.textContent = sym;
        });
    }

    window.MantisNavIcons = {
        forTab: resolveTabIcon,
        forSettings: resolveSettingsIcon,
        renderHeaderIcon,
        hydrateStaticHeaderIcons,
    };

    function _escHtml(v) {
        return String(v == null ? '' : v)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    /**
     * Shared application-wide Page Header renderer backed by the navigation registry.
     */
    window.MantisPageHeader = {
        forTabDescription: resolveTabDescription,
        forSettingsDescription: resolveSettingsDescription,
        render({ tab, settingsSection, icon, title, description, actionsHtml = '', metaHtml = '', id = '' } = {}) {
            const sym = icon || (settingsSection ? resolveSettingsIcon(settingsSection) : resolveTabIcon(tab));
            const desc = (description !== undefined && description !== null)
                ? description
                : (settingsSection ? resolveSettingsDescription(settingsSection) : resolveTabDescription(tab));
            const attr = settingsSection
                ? `data-nav-icon-settings="${_escHtml(settingsSection)}"`
                : (tab ? `data-nav-icon-tab="${_escHtml(tab)}"` : '');
            const idAttr = id ? ` id="${_escHtml(id)}"` : '';
            return `
                <header class="page-header"${idAttr}>
                    <div class="page-header-main">
                        <div class="page-header-title-row">
                            <span class="material-symbols-outlined page-header-icon" ${attr} aria-hidden="true">${_escHtml(sym)}</span>
                            <h1 class="page-header-title">${_escHtml(title || '')}</h1>
                            ${metaHtml ? `<div class="page-header-meta">${metaHtml}</div>` : ''}
                        </div>
                        ${desc ? `<p class="page-header-description">${_escHtml(desc)}</p>` : ''}
                    </div>
                    ${actionsHtml ? `<div class="page-header-actions">${actionsHtml}</div>` : ''}
                </header>
            `;
        },
    };

    const bar = document.getElementById('top-nav');
    const sidebar = document.getElementById('sidebar');
    if (!bar || !sidebar) return;

    function createMsIcon(symbol, extraClass = 'nav-ms-icon') {
        const span = document.createElement('span');
        span.className = `material-symbols-outlined ${extraClass}`;
        span.setAttribute('aria-hidden', 'true');
        span.textContent = symbol;
        return span;
    }

    function replaceNodeIcon(container, symbol, extraClass = 'nav-ms-icon') {
        if (!container || !symbol) return;
        const existing = container.querySelector(':scope > i:not(.nav-caret), :scope > .xmon-xmark, :scope > .material-symbols-outlined:not(.nav-ms-caret)');
        const ms = createMsIcon(symbol, extraClass);
        if (existing) {
            existing.replaceWith(ms);
        } else {
            container.insertBefore(ms, container.firstChild);
        }
    }

    function replaceNodeCaret(container) {
        if (!container) return;
        const existing = container.querySelector(':scope > .nav-caret, :scope > .nav-ms-caret');
        const caret = createMsIcon('chevron_right', 'nav-ms-caret');
        if (existing) {
            existing.replaceWith(caret);
        } else {
            container.appendChild(caret);
        }
    }

    function convertPanelIcons(panel) {
        if (!panel) return;
        // Direct .nav-item children
        panel.querySelectorAll(':scope > .nav-item').forEach((item) => {
            const tab = item.dataset.tab;
            const sym = TAB_ICONS[tab];
            if (sym) replaceNodeIcon(item, sym, 'nav-ms-icon nav-ms-subicon');
        });
    }

    const holderFor = (tab) => {
        const el = sidebar.querySelector(`[data-tab="${tab}"]`);
        if (!el) {
            console.warn('top-nav: no sidebar entry for', tab);
            return null;
        }
        return el;
    };

    // -------------------------------------------------------------------------
    // 1. Sidebar Header (MANTIS Brand + Collapse/Expand Toggle + Mobile Toggle)
    // -------------------------------------------------------------------------
    const brand = sidebar.querySelector('.sidebar-header');
    if (brand) {
        brand.removeAttribute('style');
        // Remove legacy hidden toggle button if present inside header
        const legacyToggle = brand.querySelector('#toggle-sidebar');
        if (legacyToggle) legacyToggle.remove();
        bar.appendChild(brand);
    }

    const collapseBtn = document.createElement('button');
    collapseBtn.type = 'button';
    collapseBtn.id = 'sidebar-collapse-btn';
    collapseBtn.className = 'sidebar-collapse-btn';
    collapseBtn.setAttribute('aria-label', 'Collapse sidebar');
    collapseBtn.setAttribute('aria-expanded', 'true');
    collapseBtn.setAttribute('data-tooltip', 'Collapse sidebar');
    const collapseIcon = createMsIcon('left_panel_close', 'nav-ms-icon');
    collapseBtn.appendChild(collapseIcon);
    brand?.appendChild(collapseBtn);

    const mobileToggle = document.createElement('button');
    mobileToggle.type = 'button';
    mobileToggle.className = 'top-nav-toggle';
    mobileToggle.setAttribute('aria-label', 'Toggle navigation menu');
    mobileToggle.setAttribute('aria-expanded', 'false');
    mobileToggle.setAttribute('aria-controls', 'main-navigation');
    mobileToggle.appendChild(createMsIcon('menu', 'nav-ms-icon'));
    brand?.appendChild(mobileToggle);
    mobileToggle.addEventListener('click', () => {
        mobileToggle.setAttribute('aria-expanded', String(bar.classList.toggle('mobile-open')));
    });

    // -------------------------------------------------------------------------
    // 2. Navigation Body (5 Workflow Sections)
    // -------------------------------------------------------------------------
    const menu = document.createElement('nav');
    menu.className = 'top-nav-menu';
    menu.id = 'main-navigation';
    menu.setAttribute('aria-label', 'Main navigation');
    bar.appendChild(menu);

    const wraps = [];
    const settingsFooter = sidebar.querySelector('.sidebar-footer');

    SECTIONS.forEach((sec) => {
        const sectionEl = document.createElement('div');
        sectionEl.className = 'nav-workflow-section';
        sectionEl.dataset.navSection = sec.id;

        const heading = document.createElement('div');
        heading.className = 'nav-workflow-heading';
        heading.textContent = sec.label;
        sectionEl.appendChild(heading);

        sec.items.forEach((g) => {
            // Settings footer moved into System section
            if (g.isSettingsFooter) {
                if (!settingsFooter) return;
                settingsFooter.classList.add('top-menu-settings');
                const btnSettings = settingsFooter.querySelector('#btn-settings');
                if (btnSettings) {
                    replaceNodeIcon(btnSettings, g.icon, 'nav-ms-icon');
                    replaceNodeCaret(btnSettings);
                    btnSettings.setAttribute('data-tooltip', g.label);
                    btnSettings.removeAttribute('title');
                    btnSettings.setAttribute('aria-label', g.label);
                }
                const settingsNav = settingsFooter.querySelector('#settings-nav');
                if (settingsNav) {
                    // Add flyout header (visible only when rendered as a collapsed flyout)
                    const flyoutHead = document.createElement('div');
                    flyoutHead.className = 'nav-flyout-header';
                    flyoutHead.textContent = g.label;
                    settingsNav.insertBefore(flyoutHead, settingsNav.firstChild);

                    settingsNav.querySelectorAll('.settings-nav-item').forEach((item) => {
                        const key = item.dataset.settingsSection;
                        const sym = SETTINGS_ICONS[key] || 'tune';
                        replaceNodeIcon(item, sym, 'nav-ms-icon nav-ms-subicon');
                    });
                    settingsNav.querySelectorAll('.settings-nav-route').forEach((item) => {
                        const sym = TAB_ICONS[item.dataset.tab] || 'verified_user';
                        replaceNodeIcon(item, sym, 'nav-ms-icon nav-ms-subicon');
                    });
                }
                sectionEl.appendChild(settingsFooter);
                return;
            }

            // Direct leaf link
            if (g.direct) {
                const holder = holderFor(g.tabs[0]);
                if (!holder) return;
                holder.classList.add('top-menu-direct');
                holder.setAttribute('role', 'button');
                holder.setAttribute('tabindex', '0');
                holder.setAttribute('data-tooltip', g.label);
                holder.removeAttribute('title');
                holder.setAttribute('aria-label', g.label);
                replaceNodeIcon(holder, g.icon, 'nav-ms-icon');
                let span = holder.querySelector(':scope > span:not(.material-symbols-outlined)');
                if (!span) {
                    span = document.createElement('span');
                    holder.appendChild(span);
                }
                span.className = 'nav-label';
                span.textContent = g.label;
                holder.addEventListener('keydown', (event) => {
                    if (event.key === 'Enter' || event.key === ' ') {
                        event.preventDefault();
                        holder.click();
                    }
                });
                sectionEl.appendChild(holder);
                return;
            }

            // Expandable parent module
            const wrap = document.createElement('div');
            wrap.className = 'top-menu';
            wrap.dataset.topMenu = g.id;

            const panelId = `nav-panel-${g.id}`;
            const trigger = document.createElement('button');
            trigger.type = 'button';
            trigger.className = 'top-menu-trigger';
            trigger.setAttribute('data-tooltip', g.label);
            trigger.setAttribute('aria-label', g.label);
            trigger.setAttribute('aria-expanded', 'false');
            trigger.setAttribute('aria-controls', panelId);

            trigger.appendChild(createMsIcon(g.icon, 'nav-ms-icon'));
            const labelSpan = document.createElement('span');
            labelSpan.className = 'nav-label';
            labelSpan.textContent = g.label;
            trigger.appendChild(labelSpan);
            trigger.appendChild(createMsIcon('chevron_right', 'nav-ms-caret'));

            const panel = document.createElement('div');
            panel.className = 'top-menu-panel';
            panel.id = panelId;

            const flyoutHead = document.createElement('div');
            flyoutHead.className = 'nav-flyout-header';
            flyoutHead.textContent = g.label;
            panel.appendChild(flyoutHead);

            g.tabs.forEach((tab) => {
                const holder = holderFor(tab);
                if (holder) panel.appendChild(holder);
            });
            convertPanelIcons(panel);

            wrap.append(trigger, panel);
            sectionEl.appendChild(wrap);
            wraps.push(wrap);
        });

        menu.appendChild(sectionEl);
    });

    // -------------------------------------------------------------------------
    // 3. Collapsed Rail Floating Tooltip (never clipped by overflow-y)
    // -------------------------------------------------------------------------
    const tooltipEl = document.createElement('div');
    tooltipEl.id = 'nav-rail-tooltip';
    tooltipEl.className = 'nav-rail-tooltip';
    tooltipEl.setAttribute('role', 'tooltip');
    tooltipEl.hidden = true;
    document.body.appendChild(tooltipEl);

    function hideTooltip() {
        tooltipEl.hidden = true;
    }

    function showTooltip(target) {
        if (!bar.classList.contains('is-collapsed')) return;
        const text = target.getAttribute('data-tooltip');
        if (!text || target.parentElement.open) return;
        // Don't overlap an open flyout for the same item
        const parentWrap = target.closest('.top-menu, .top-menu-settings');
        if (parentWrap && parentWrap.querySelector('.is-flyout')) return;
        tooltipEl.textContent = text;
        tooltipEl.hidden = false;
        const rect = target.getBoundingClientRect();
        const top = Math.round(rect.top + (rect.height / 2) - (tooltipEl.offsetHeight / 2));
        tooltipEl.style.left = `${Math.round(rect.right + 10)}px`;
        tooltipEl.style.top = `${Math.max(8, top)}px`;
    }

    bar.addEventListener('mouseenter', (e) => {
        const target = e.target.closest('[data-tooltip]');
        if (target && bar.contains(target)) showTooltip(target);
    }, true);

    bar.addEventListener('mouseleave', (e) => {
        const target = e.target.closest('[data-tooltip]');
        if (target && bar.contains(target)) hideTooltip();
    }, true);

    bar.addEventListener('focusin', (e) => {
        const target = e.target.closest('[data-tooltip]');
        if (target && bar.contains(target)) showTooltip(target);
    });

    bar.addEventListener('focusout', () => hideTooltip());
    bar.addEventListener('toggle', hideTooltip, true);
    menu.addEventListener('scroll', hideTooltip, { passive: true });

    // -------------------------------------------------------------------------
    // 4. Collapsed Flyout Popover Management (never clipped by overflow-y)
    // -------------------------------------------------------------------------
    let activeFlyout = null; // { panel, trigger }

    function closeFlyout(restoreFocus = false) {
        if (!activeFlyout) return;
        const { panel, trigger } = activeFlyout;
        panel.classList.remove('is-flyout');
        panel.style.top = '';
        panel.style.left = '';
        panel.style.maxHeight = '';
        if (trigger) {
            trigger.classList.remove('flyout-open');
            trigger.setAttribute('aria-expanded', 'false');
            if (restoreFocus) trigger.focus();
        }
        activeFlyout = null;
    }

    function openFlyout(panel, trigger) {
        hideTooltip();
        if (activeFlyout && activeFlyout.panel === panel) {
            closeFlyout(false);
            return;
        }
        closeFlyout(false);
        panel.classList.add('is-flyout');
        trigger.classList.add('flyout-open');
        trigger.setAttribute('aria-expanded', 'true');

        const rect = trigger.getBoundingClientRect();
        const barRect = bar.getBoundingClientRect();
        const left = Math.round(barRect.right + 8);
        const maxH = Math.min(window.innerHeight - 24, 560);
        panel.style.left = `${left}px`;
        panel.style.maxHeight = `${maxH}px`;
        // Measure after becoming visible so we can clamp to viewport bottom
        const panelH = Math.min(panel.scrollHeight + 16, maxH);
        let top = Math.round(rect.top);
        if (top + panelH > window.innerHeight - 12) {
            top = Math.max(12, window.innerHeight - 12 - panelH);
        }
        panel.style.top = `${top}px`;
        activeFlyout = { panel, trigger };
    }

    // -------------------------------------------------------------------------
    // 5. Collapse / Expand State Persistence & Responsive Auto-Collapse
    // -------------------------------------------------------------------------
    let userPrefCollapsed = false;
    try {
        userPrefCollapsed = localStorage.getItem(STORAGE_KEY) === '1';
    } catch {
        userPrefCollapsed = false;
    }
    let responsiveOverride = null; // null = follow responsive rule, true/false = user toggled while narrow

    function computeEffectiveCollapsed() {
        const w = window.innerWidth;
        if (w <= MOBILE_BREAKPOINT_PX) return false;
        if (w <= RESPONSIVE_COLLAPSE_PX) {
            return responsiveOverride !== null ? responsiveOverride : true;
        }
        responsiveOverride = null;
        return userPrefCollapsed;
    }

    function applyCollapsedState(collapsed) {
        closeFlyout(false);
        hideTooltip();
        bar.classList.toggle('is-collapsed', collapsed);
        document.body.classList.toggle('sidebar-is-collapsed', collapsed);
        collapseIcon.textContent = collapsed ? 'left_panel_open' : 'left_panel_close';
        const label = collapsed ? 'Expand sidebar' : 'Collapse sidebar';
        collapseBtn.setAttribute('aria-label', label);
        collapseBtn.setAttribute('aria-expanded', String(!collapsed));
        collapseBtn.setAttribute('data-tooltip', label);
        syncActive();
    }

    collapseBtn.addEventListener('click', () => {
        const next = !bar.classList.contains('is-collapsed');
        if (window.innerWidth <= RESPONSIVE_COLLAPSE_PX && window.innerWidth > MOBILE_BREAKPOINT_PX) {
            responsiveOverride = next;
        } else {
            userPrefCollapsed = next;
            try {
                localStorage.setItem(STORAGE_KEY, next ? '1' : '0');
            } catch {
                // Ignore storage quota errors
            }
        }
        applyCollapsedState(next);
    });

    let resizeTimer = null;
    window.addEventListener('resize', () => {
        clearTimeout(resizeTimer);
        resizeTimer = setTimeout(() => {
            const desired = computeEffectiveCollapsed();
            if (bar.classList.contains('is-collapsed') !== desired) {
                applyCollapsedState(desired);
            } else if (activeFlyout) {
                closeFlyout(false);
            }
        }, 80);
    });

    // -------------------------------------------------------------------------
    // 6. Active State, Aria Attributes & Caret Synchronization
    // -------------------------------------------------------------------------
    const setHasActive = (el, has) => {
        if (el.classList.contains('has-active') !== has) el.classList.toggle('has-active', has);
    };

    const syncCaret = (caretEl, isOpen) => {
        if (!caretEl) return;
        const target = isOpen ? 'keyboard_arrow_down' : 'chevron_right';
        if (caretEl.textContent !== target) caretEl.textContent = target;
    };

    const syncActive = () => {
        const isCollapsed = bar.classList.contains('is-collapsed');

        // Clear/set aria-current on all leaf items
        bar.querySelectorAll('.nav-item, .settings-nav-item, .settings-nav-route').forEach((item) => {
            if (item.classList.contains('active')) {
                item.setAttribute('aria-current', 'page');
            } else {
                item.removeAttribute('aria-current');
            }
        });

        wraps.forEach((wrap) => {
            const panel = wrap.querySelector('.top-menu-panel');
            const trigger = wrap.querySelector('.top-menu-trigger');
            const isOpen = isCollapsed
                ? panel.classList.contains('is-flyout')
                : wrap.classList.contains('open');
            setHasActive(wrap, !!panel.querySelector('.nav-item.active'));
            trigger.setAttribute('aria-expanded', String(isOpen));
            syncCaret(trigger.querySelector('.nav-ms-caret'), isOpen);

        });

        if (settingsFooter) {
            const btnSettings = settingsFooter.querySelector('#btn-settings');
            const settingsNav = settingsFooter.querySelector('#settings-nav');
            const isOpen = isCollapsed
                ? Boolean(settingsNav && settingsNav.classList.contains('is-flyout'))
                : settingsFooter.classList.contains('settings-expanded');
            setHasActive(
                settingsFooter,
                !!(settingsFooter.querySelector('.settings-nav-item.active, .settings-nav-route.active')
                    || settingsFooter.querySelector('#btn-settings.active'))
            );
            if (btnSettings) {
                btnSettings.setAttribute('aria-expanded', String(isOpen));
                syncCaret(btnSettings.querySelector('.nav-ms-caret'), isOpen);
            }
        }

        // Enforce single page heading: hide .content-header on pages that render their own .page-header
        const OWN_HEADER_TABS = new Set([
            'todays-intel', 'ransom-overview', 'ransom-victims', 'ransom-groups',
            'ransom-trends', 'ransom-regions', 'ransom-notes', 'ransom-crypto',
            'cti', 'intel-reports', 'poc-index', 'aof-intel', 'osv-malicious', 'data-feeds',
            'opendir', 'c2-hunting-catalog', 'exposure-monitor',
            'ta', 'mwtools',
            'hunting-library', 'yara-explorer', 'yara-scanner', 'yara-workbench',
            'sigma-rules', 'sigma-stats', 'sigma-emerging', 'sigma-mitre', 'sigma-convert', 'sigma-manager',
            'similarity-dashboard', 'similarity-entities', 'similarity-compare',
            'x-monitor', 'breach-watcher', 'tg-channel-mon',
            'credential-stealer', 'ti-cases', 'aem',
            'binary-lab', 'binary-reversing', 'malware-db', 'samples-downloader',
            'api-endpoints', 'tg-auth-settings',
        ]);
        const contentHeaderEl = document.querySelector('.main-content > .content-header');
        const activeSettings = bar.querySelector('.settings-nav-item.active');
        const activeLeaf = bar.querySelector('.nav-item.active, .settings-nav-route.active')
            || bar.querySelector('.top-menu-direct.active');
        const activeTabId = activeLeaf ? activeLeaf.dataset.tab : '';

        if (contentHeaderEl) {
            if (activeSettings || (activeTabId && OWN_HEADER_TABS.has(activeTabId))) {
                contentHeaderEl.style.display = 'none';
            }
        }

        // Keep shared .content-header icon & description in sync with the active sidebar item
        const headerIcon = document.getElementById('current-tab-icon');
        if (headerIcon) {
            let sym = null;
            if (activeSettings) {
                sym = resolveSettingsIcon(activeSettings.dataset.settingsSection);
            } else if (activeTabId) {
                sym = resolveTabIcon(activeTabId);
            }
            if (sym && headerIcon.textContent !== sym) {
                headerIcon.textContent = sym;
            }
        }

        const headerDesc = document.getElementById('current-tab-description');
        if (headerDesc) {
            const desc = activeSettings
                ? resolveSettingsDescription(activeSettings.dataset.settingsSection)
                : resolveTabDescription(activeTabId);
            if (headerDesc.textContent !== desc) {
                headerDesc.textContent = desc;
            }
            headerDesc.hidden = !desc;
        }

        // Keep global workspace breadcrumbs in sync with active sidebar hierarchy
        renderBreadcrumbs();
    };

    // -------------------------------------------------------------------------
    // 6b. Dynamic Global Breadcrumbs & Quick IOC Lookup (Ctrl+K)
    // -------------------------------------------------------------------------
    // Modules whose tabs live inside the page: the active tab becomes the last crumb.
    const TABBED_MODULES = [
        { match: /^sigma-/, tab: '#sigma-pane .sigma-header-nav .sigma-nav-tab.active' },
        { match: /^yara-/, tab: '#yara-pane .sigma-header-nav .sigma-nav-tab.active' },
        { match: /^hunting-library$/, tab: '#hunting-library-pane .sigma-header-nav .sigma-nav-tab.active' },
        { match: /^credential-stealer$/, tab: '#credential-stealer-pane .sigma-header-nav .sigma-nav-tab.active' },
        { match: /^tg-channel-mon$/, tab: '#tg-channel-mon-section .sigma-header-nav .sigma-nav-tab.active' },
        { match: /^breach-watcher$/, tab: '#breach-watcher-pane .sigma-header-nav .sigma-nav-tab.active' },
        { match: /^similarity-/, tab: '#similarity-pane .sim-tab.active' },
        { match: /^aof-intel$/, tab: '#aof-intel-pane .sigma-header-nav .sigma-nav-tab.active' },
        { match: /^ti-cases$/, tab: '#ti-cases-pane .sigma-header-nav .sigma-nav-tab.active', detail: '#ti-cases-pane' },
        { match: /^aem$/, tab: '#aem-pane .sigma-header-nav .sigma-nav-tab.active' },
        { match: /^ransom-/, tab: '#ransomware-monitor-pane .sigma-header-nav .sigma-nav-tab.active' },
    ];

    const activeTabLabelFor = (mod) => {
        const tabs = [...document.querySelectorAll(mod.tab)];
        const tab = tabs.find((el) => el.getClientRects().length) || tabs[0];
        return tab ? [...tab.childNodes].filter((n) => !n.matches?.('.material-symbols-outlined, small, [class*="count"]')).map((n) => n.textContent).join(' ').trim() : '';
    };
    window.addEventListener('mantis:subtab', () => renderBreadcrumbs());

    function renderBreadcrumbs() {
        const nav = document.getElementById('workspace-breadcrumbs');
        if (!nav) return;

        const homePane = document.getElementById('mantis-home-pane');
        const isHomeVisible = Boolean(homePane && homePane.style.display !== 'none' && getComputedStyle(homePane).display !== 'none');

        const activeSettings = bar.querySelector('.settings-nav-item.active');
        const activeLeaf = activeSettings
            || bar.querySelector('.nav-item.active, .settings-nav-route.active')
            || bar.querySelector('.top-menu-direct.active');

        const crumbs = [];

        if (isHomeVisible || !activeLeaf) {
            crumbs.push({ label: 'Home', current: true });
        } else {
            // 1. Functional workflow section heading (non-navigable)
            const sectionEl = activeLeaf.closest('.nav-workflow-section');
            const sectionHeading = sectionEl?.querySelector(':scope > .nav-workflow-heading')?.textContent?.trim();
            if (sectionHeading) {
                crumbs.push({ label: sectionHeading });
            }

            // 2. Top-level module container (if leaf is nested inside .top-menu or .top-menu-settings)
            const topMenu = activeLeaf.closest('.top-menu');
            const topSettings = activeLeaf.closest('.top-menu-settings');
            if (topMenu) {
                const modLabel = topMenu.querySelector(':scope > .top-menu-trigger > .nav-label')?.textContent?.trim();
                if (modLabel && modLabel !== sectionHeading) {
                    crumbs.push({ label: modLabel });
                }
            } else if (topSettings && activeLeaf.id !== 'btn-settings') {
                crumbs.push({ label: 'Settings' });
            }

            // 3. Current destination leaf
            const leafLabel = activeLeaf.querySelector(':scope > span:not(.material-symbols-outlined)')?.textContent?.trim()
                || activeLeaf.textContent?.trim();
            if (leafLabel) {
                // Deduplicate adjacent identical labels (e.g., IOC Search > IOC Search)
                if (crumbs.length && crumbs[crumbs.length - 1].label.toLowerCase() === leafLabel.toLowerCase()) {
                    crumbs[crumbs.length - 1].current = true;
                    crumbs[crumbs.length - 1].onClick = null;
                } else {
                    crumbs.push({ label: leafLabel, current: true });
                }
            }
        }

        // Modules with in-page tabs: the active tab is the current destination
        const tabModule = !isHomeVisible && !activeSettings && TABBED_MODULES.find((mod) => mod.match.test(activeLeaf?.dataset.tab || ''));
        const activeTabLabel = tabModule ? activeTabLabelFor(tabModule) : '';
        if (activeTabLabel && crumbs.length) {
            const last = crumbs[crumbs.length - 1];
            last.current = false;
            last.onClick = () => activeLeaf.click();
            crumbs.push({ label: activeTabLabel, current: true });
            // A record that is open inside the tab, for example one case
            const detail = tabModule.detail && document.querySelector(tabModule.detail)?.dataset.crumb;
            if (detail) {
                Object.assign(crumbs[crumbs.length - 1], { current: false, onClick: () => document.querySelector(tabModule.tab)?.click() });
                crumbs.push({ label: detail, current: true });
            }
        }

        // Render clean accessible breadcrumb list
        nav.innerHTML = '';
        const ol = document.createElement('ol');
        ol.className = 'ws-breadcrumb-list';

        crumbs.forEach((c, idx) => {
            if (idx > 0) {
                const sepLi = document.createElement('li');
                sepLi.className = 'ws-crumb-sep-item';
                sepLi.setAttribute('aria-hidden', 'true');
                sepLi.appendChild(createMsIcon('chevron_right', 'ws-crumb-sep'));
                ol.appendChild(sepLi);
            }
            const li = document.createElement('li');
            li.className = 'ws-crumb-item';
            if (c.current) {
                const span = document.createElement('span');
                span.className = 'ws-crumb-current';
                span.setAttribute('aria-current', 'page');
                span.textContent = c.label;
                li.appendChild(span);
            } else if (typeof c.onClick === 'function') {
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'ws-crumb-btn';
                btn.textContent = c.label;
                btn.addEventListener('click', c.onClick);
                li.appendChild(btn);
            } else {
                const span = document.createElement('span');
                span.className = 'ws-crumb-parent';
                span.textContent = c.label;
                li.appendChild(span);
            }
            ol.appendChild(li);
        });

        nav.appendChild(ol);
    }

    function openQuickIocLookup() {
        const iocTab = bar.querySelector('[data-tab="ioc-search"]');
        if (iocTab) iocTab.click();
        setTimeout(() => {
            const input = document.getElementById('ioc-input');
            if (input) {
                input.focus();
                input.select();
            }
        }, 40);
    }

    document.getElementById('ws-quick-lookup-btn')?.addEventListener('click', openQuickIocLookup);
    document.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) {
            e.preventDefault();
            openQuickIocLookup();
        }
    });

    // -------------------------------------------------------------------------
    // 7. Click & Keyboard Delegation
    // -------------------------------------------------------------------------
    document.addEventListener('click', (e) => {
        const isCollapsed = bar.classList.contains('is-collapsed');

        // Direct module click
        if (e.target.closest('.top-menu-direct')) {
            closeFlyout(false);
            bar.classList.remove('mobile-open');
            mobileToggle.setAttribute('aria-expanded', 'false');
            return;
        }

        // Expandable module trigger click
        const trigger = e.target.closest('.top-menu-trigger');
        if (trigger && bar.contains(trigger)) {
            const wrap = trigger.parentElement;
            const panel = wrap.querySelector('.top-menu-panel');
            if (isCollapsed) {
                openFlyout(panel, trigger);
            } else {
                const willOpen = !wrap.classList.contains('open');
                wrap.classList.toggle('open', willOpen);
                syncActive();
            }
            e.preventDefault();
            e.stopPropagation();
            return;
        }

        // Settings parent click
        const btnSettings = e.target.closest('#btn-settings');
        if (btnSettings && bar.contains(btnSettings)) {
            if (isCollapsed && settingsFooter) {
                const settingsNav = settingsFooter.querySelector('#settings-nav');
                if (settingsNav) openFlyout(settingsNav, btnSettings);
                e.preventDefault();
                e.stopPropagation();
                return;
            }
            // In expanded mode, allow app.js to toggle settings-expanded naturally
            setTimeout(syncActive, 0);
            return;
        }

        // Click inside a flyout or inline panel
        const inPanel = e.target.closest('.top-menu-panel, .settings-nav');
        if (inPanel) {
            const leaf = e.target.closest('.nav-item, .settings-nav-item, .settings-nav-route');
            if (leaf) {
                if (isCollapsed) {
                    closeFlyout(false);
                }
                bar.classList.remove('mobile-open');
                mobileToggle.setAttribute('aria-expanded', 'false');
            }
            return;
        }

        // Clicking outside closes any open collapsed flyout (never collapses expanded groups!)
        if (activeFlyout) {
            closeFlyout(false);
        }
    }, true);

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && activeFlyout) {
            e.preventDefault();
            closeFlyout(true);
        }
    });

    // Observe active/expanded mutations from app.js
    const observer = new MutationObserver(syncActive);
    wraps.forEach((wrap) => {
        observer.observe(wrap.querySelector('.top-menu-panel'), {
            attributes: true,
            subtree: true,
            attributeFilter: ['class'],
        });
    });
    if (settingsFooter) {
        observer.observe(settingsFooter, {
            attributes: true,
            subtree: true,
            attributeFilter: ['class'],
        });
    }
    bar.querySelectorAll('.top-menu-direct').forEach((el) => {
        observer.observe(el, { attributes: true, attributeFilter: ['class'] });
    });
    const homePaneObs = document.getElementById('mantis-home-pane');
    if (homePaneObs) {
        observer.observe(homePaneObs, { attributes: true, attributeFilter: ['style', 'class'] });
    }

    // Initialize sidebar state and hydrate declarative page header icons
    hydrateStaticHeaderIcons();
    applyCollapsedState(computeEffectiveCollapsed());
})();

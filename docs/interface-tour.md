# Interface Tour

The sidebar groups every workbench. Labels below are the ones shown in the UI. Modules with several views (SIGMA, YARA, Similarity, Breach Monitoring, Ransomware Intelligence) have one sidebar entry; their views are horizontal tabs inside the page.

## Layout

- **Home**: the entry screen. Entering a workbench opens it in the main area.
- **Sidebar**: eight sections. Collapsed, it shows icons only.
- **Workspace**: the open tab. Modules with several views show them as horizontal tabs.
- **MANTIS AI panel**: opens over most result pages and reads the visible results and the current case.
- **Settings**: API keys, AI provider, GitHub repositories, deployment mode, and (Team Server) user management.

## IOC Intelligence

| Sidebar label | Tab ID | Purpose | Guide |
| --- | --- | --- | --- |
| IOC Search | `ioc-search` | Lookup of hashes, domains, IPs, URLs, keywords | [IOC Search](ioc-search.md) |
| IOC Lookup History | `history` | Local record of past lookups; saved AI reports | [IOC Search](ioc-search.md#history) |
| Infra Search | `infra` | Seed fingerprinting and multi-engine hunts | [Infrastructure Hunting](infrastructure-hunting.md) |
| Exposure Management | `aem` | Assets of an organization, their exposures and relevant threats | [Exposure Management](exposure-management.md) |
| Infra History | `infra-history` | Your Infra Search investigations, and older lookups of this browser | [Infrastructure Hunting](infrastructure-hunting.md#save-reopen-and-use-an-investigation) |
| OpenDir Hunt | `opendir` | Threat-related open directories, their files, hunts and bookmarks | [Infrastructure Hunting](infrastructure-hunting.md#opendir-hunt) |
| C2 Hunting Catalog | `c2-hunting-catalog` | Searchable C2 playbook queries | [Infrastructure Hunting](infrastructure-hunting.md#c2-playbook-catalog) |
| C2 & Tool Exposure | `exposure-monitor` | Tracked exposure queries for C2 and tooling | [Infrastructure Hunting](infrastructure-hunting.md#c2--tool-exposure) |
| Data Feeds | `data-feeds` | Feed catalog, toggles, API key status | [IOC Search](ioc-search.md#data-feeds) |

## Threat Intelligence

| Sidebar label | Tab ID | Purpose | Guide |
| --- | --- | --- | --- |
| Today's Intelligence | `todays-intel` | Daily consolidated view and AI brief | [Threat Intelligence](threat-intelligence.md#todays-intelligence) |
| Ransomware Intelligence | `ransom-overview` | Overview, Victims, Groups, Trends, Regions, Notes and Wallets | [Threat Intelligence](threat-intelligence.md#ransomware-intelligence) |
| CTI Articles | `cti` | Local CTI article corpus and AI summaries | [Threat Intelligence](threat-intelligence.md#cti-articles) |
| Country & Industry Reports | `intel-reports` | Articles by country and industry, with AI briefs | [Threat Intelligence](threat-intelligence.md#country--industry-reports) |
| Vulnerability Intel | `poc-index` | CVE, PoC, KEV and EPSS index | [Threat Intelligence](threat-intelligence.md#vulnerability-intel) |
| AOF Intelligence | `aof-intel` | Agentic offensive frameworks: infrastructure, incidents, artifacts, detections | [Offensive AI Intelligence](offensive-ai-intelligence.md#aof-intelligence) |
| Malicious Packages | `osv-malicious` | Malicious packages from OSV | [Threat Intelligence](threat-intelligence.md#malicious-packages) |

## Threat Knowledge

| Sidebar label | Tab ID | Purpose | Guide |
| --- | --- | --- | --- |
| Threat Actors | `ta` | Threat groups and surveillance vendors from five sources, including Kaspersky TIP | [Threat Knowledge](threat-knowledge.md#threat-actors-and-malware--tools) |
| Malware & Tools | `mwtools` | Malware families and tools from MISP Galaxy and Malpedia | [Threat Knowledge](threat-knowledge.md#threat-actors-and-malware--tools) |
| Threat Hunting Library | `hunting-library` | Hunting queries and VT hunting notifications | [Threat Knowledge](threat-knowledge.md#threat-hunting-library) |
| Sigma: Rules Explorer, Rules Stats, Emerging Threats, MITRE ATT&CK, Convert to Query, Manager | `sigma-rules`, `sigma-stats`, `sigma-emerging`, `sigma-mitre`, `sigma-convert`, `sigma-manager` | Sigma rule work | [Sigma Rules](sigma-rules.md) |
| YARA (tabs: Rules Explorer, Sample Scanner, Rule Workbench) | `yara-explorer` | YARA work | [YARA](yara.md) |
| Similarity: Overview, Families, Compare | `similarity-dashboard`, `similarity-entities`, `similarity-compare` | Malware similarity | [Similarity](similarity.md) |

## Monitor

| Sidebar label | Tab ID | Purpose | Guide |
| --- | --- | --- | --- |
| X Monitoring | `x-monitor` | Public X account timeline | [Monitoring](monitoring.md#x-monitoring) |
| Breach Monitoring | `breach-watcher` | Breach reports, HIBP catalog and Leak-Lookup | [Monitoring](monitoring.md#breach-monitoring) |
| Stealer Intelligence | `credential-stealer` | Stealer-log evidence, exposure search, and watchlists | [Monitoring](monitoring.md#credential-stealer) |

## Drawer and Viewer

| Sidebar label | Tab ID | Guide |
| --- | --- | --- |
| Diagram | `diagram-draw` | [Drawing Tools](drawing-tools.md) |
| Flow Chart | `flowchart-draw` | [Drawing Tools](drawing-tools.md) |
| Mindmap | `mindmap-draw` | [Drawing Tools](drawing-tools.md) |
| Map Chart | `mapchart-draw` | [Drawing Tools](drawing-tools.md) |
| Chart Creator | `chart-creator` | [Drawing Tools](drawing-tools.md) |
| Mermaid Viewer | `mermaid-draw` | [Drawing Tools](drawing-tools.md) |
| Markdown Viewer | `markdown-draw` | [Drawing Tools](drawing-tools.md) |

## Reverse Engineering

| Sidebar label | Tab ID | Guide |
| --- | --- | --- |
| AI Binary Analysis Lab | `binary-lab` | [AI Binary Analysis Lab](ai_binary_lab.md) |
| Malware Repository | `malware-db` | [Threat Knowledge](threat-knowledge.md#malware-repository) |

## Sample Downloader

| Sidebar label | Tab ID | Guide |
| --- | --- | --- |
| Sample Downloader | `samples-downloader` | [Sample Downloader](vt_bulk_downloader.md) |

## Telegram Toolkit

| Sidebar label | Tab ID | Guide |
| --- | --- | --- |
| Telegram | `tg-channel-mon` | [Telegram Toolkit](telegram-toolkit.md#telegram-auth-settings) |
| Bot Info | `tg-info` | [Telegram Toolkit](telegram-toolkit.md#telegram-auth-settings) |
| Dump Messages | `tg-invest` | [Telegram Toolkit](telegram-toolkit.md#dump-messages) |
| Discord C2 Dump | `discord-c2-dump` | [Telegram Toolkit](telegram-toolkit.md#discord-c2-dump) |
| Telegram Auth Settings | `tg-auth-settings` | [Telegram Toolkit](telegram-toolkit.md#telegram-auth-settings) |

## UI Design Standards — Shared Page Header

Every navigable MANTIS module and subpage **must** render exactly one primary page heading using the shared `.page-header` component (defined in `frontend/top-nav.css` and `window.MantisPageHeader` in `frontend/top-nav.js`).

Mandatory structure:

1. **Matching sidebar icon:** `24px` Material Symbols Outlined (`#E2E8F0`, neutral color — no yellow icons, colored containers, or glows) matching the module's sidebar entry in `frontend/top-nav.js`.
2. **Page title:** `24px`, `Plus Jakarta Sans`, `font-weight: 600`, `#E2E8F0`, matching the sidebar and breadcrumb label.
3. **Mandatory concise description:** One sentence (10–20 words, `13px`, `#94A3B8`) describing the module's purpose, registered in `TAB_DESCRIPTIONS` / `SETTINGS_DESCRIPTIONS` in `frontend/top-nav.js` and aligned with the page title text (`padding-left: 36px`) rather than the icon.
4. **Optional right-aligned actions:** Page-level buttons or compact status metadata inside `.page-header-actions`.

Prohibited patterns for new and existing modules:
- Duplicate page headings, legacy hero banner cards, decorative uppercase category kickers, or hardcoded per-module header styling.
- Pages without a concise one-sentence description beneath the title.

## UI Design Standards — Icon System (Google Material Symbols Outlined)

Google **Material Symbols Outlined** (self-hosted offline in `frontend/assets/fonts/material-symbols-outlined.woff2`) is the **mandatory** UI icon family for all current and future MANTIS modules. Font Awesome is retired and must not be introduced as a runtime or CDN dependency.

Standard configuration (`frontend/top-nav.css`):

- **Font settings:** `FILL: 0`, `wght: 400`, `GRAD: 0`, `opsz: 24`.
- **Contextual scale:** `14–16px` metadata/inline (`.ms-xs` / `.ms-sm`), `18px` buttons and form controls (`.ms-md`), `20px` sidebar navigation and section headings (`.ms-nav` / `.ms-section`), `24px` page headings and dashboard metric cards (`.ms-lg` / `.ms-metric`), `36px` empty states (`.ms-empty`), and `.ms-spin` for active loading indicators.
- **Loading animation standard:** Active asynchronous operations use `<span class="material-symbols-outlined ms-spin" aria-hidden="true">progress_activity</span>` (0.85s linear 360° center-origin rotation, inheriting text color, respecting `prefers-reduced-motion: reduce`). Only animate active pending operations; immediately transition to `check_circle`, `cancel`/`error`, or the idle icon upon completion, failure, timeout, or cancellation.
- **Neutral color policy:** Use neutral colors by default (`#E2E8F0` primary, `#94A3B8` secondary, button icons inherit text color). Reserve semantic colors exclusively for meaningful operational status (success, warning, error, severity) — never use arbitrary category colors or decorative icon containers.
- **Third-party branding:** Preserve official local provider logos (`frontend/assets/provider-logos/`) and the MANTIS brand mark; use capability-based Material Symbols as the fallback for third-party integrations without a local logo.

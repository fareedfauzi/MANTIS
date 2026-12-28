<img width="2172" height="724" alt="659156792-55b2de1d-68a3-478e-8df6-129f78aafa63" src="https://github.com/user-attachments/assets/76e554d2-e1c0-44dd-b45d-bc6b9d8d79a6" />

# MANTIS

MANTIS stands for **Multi-source Analysis and Threat Intelligence Search**. **MANTIS** is a threat intelligence workbench for IOC enrichment, OSINT CTI collection, ransomware and breach monitoring, YARA operations, and much more.

## Highlights

- **IOC and infrastructure intelligence**: Search hashes, domains, IPs, URLs, keywords, and infrastructure; choose providers; pivot from returned evidence; inspect prior lookups; and use dedicated Infra Search, OpenDir Hunt, C2 Hunting Catalog, C2 & Tool Exposure, Data Feeds, and Infra History workbenches.
- **Threat-intelligence collection**: Today's Intelligence, RSS-backed CTI Articles, Country & Industry Reports, ransomware intelligence, vulnerability/PoC intelligence, OSV malicious packages, threat actors, malware/tool knowledge, and a synchronized Threat Hunting Library.
- **Detection engineering**: Full SIGMA explorer, statistics, emerging-threat and MITRE ATT&CK views, query conversion, repository management, plus YARA exploration, scanning, validation, testing, authoring, and AI-assisted repair.
- **Malware analysis and acquisition**: Similarity families and comparisons, an IDA/Ghidra-backed AI Binary Analysis Lab, a manual Binary Reversing workspace, a local Malware Repository, and VirusTotal bulk sample downloads.
- **Monitoring and underground collection**: X Monitoring, Breach Monitoring, Stealer Intelligence ingestion and watchlists, Telegram account/channel and bot workflows, and resumable Discord guild evidence collection.
- **Investigation management**: Case Manager for notes, IOCs, samples, evidence, related cases, MITRE ATT&CK techniques, visualizations and reports, and MalwareBazaar sample lookup/download.
- **Analyst drawing tools**: Diagram, flowchart, mind-map, map-chart, chart, Mermaid, and Markdown workspaces for turning investigation material into reusable visuals.
- **Dual deployment modes**: Local Workstation mode with native Windows pickers, or authenticated Team Server mode with per-user encrypted API-key vaults, server tool discovery, web uploads, and shared staging areas.

## Open-Source Differentiation

MANTIS acknowledges the strong open-source projects that already address important parts of cyber threat intelligence, OSINT, sharing, and enrichment. The comparison below is intended to show differences in product scope rather than make an absolute quality ranking.

**Legend:** ✅ Built-in · ◐ Partial / integration · — Not included

| Project | Primary focus | IOC and OSINT enrichment | CTI knowledge | Continuous monitoring | YARA and malware analysis | Social / Telegram | AI and reporting |
|---|---|---:|---:|---:|---:|---:|---:|
| **[MANTIS](https://github.com/fareedfauzi/MANTIS)** | Unified analyst workbench | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| [IntelOwl](https://github.com/intelowlproject/IntelOwl) | IOC and file enrichment | ✅ | ◐ | ◐ | ✅ | — | ◐ |
| [OpenCTI](https://github.com/OpenCTI-Platform/opencti) | STIX knowledge graph | ◐ | ✅ | ◐ | — | ◐ | ◐ |
| [MISP](https://github.com/MISP/MISP) | Intelligence sharing | ✅ | ✅ | ✅ | ◐ | ◐ | ◐ |
| [YETI](https://github.com/yeti-platform/yeti) | CTI and DFIR enrichment | ✅ | ✅ | ◐ | ◐ | — | — |
| [SpiderFoot](https://github.com/smicallef/spiderfoot) | OSINT and attack-surface mapping | ✅ | ◐ | ◐ | — | ◐ | — |
| [OpenOSINT](https://github.com/OpenOSINT/OpenOSINT) | AI-assisted passive OSINT | ✅ | ◐ | — | — | ◐ | ✅ |
| [Watcher](https://github.com/thalesgroup-cert/Watcher) | AI-powered CTI monitoring | ◐ | ◐ | ✅ | — | — | ✅ |

Based on publicly documented open-source capabilities as of **November 2026**. Integrations and available features may change.

## Home

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/0252710a-7ec1-49f7-8f42-3210060607c6" />

The Home page is the entry point to MANTIS. From here, **Click to Enter** opens IOC Search and starts the main investigation workflow.

Returning Home also closes the active workspace and brings the interface back to its initial state.

## IOC Search

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/1604917f-7eb2-4d8d-8a67-3c77b4b0b16e" />

IOC Search is where most investigations start. It accepts **hashes, domains, IP addresses, URLs, keywords, and infrastructure queries**, with Auto-Detect available when the indicator type is not specified.

Before running a lookup, analysts can choose which intelligence providers to query. MANTIS collects the results and presents them as provider-specific cards rather than mixing everything into a single verdict.

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/15a5e686-5505-467e-bdf5-494200329e6e" />

Depending on the indicator and available sources, results may include reputation, detections, MISP event context, passive DNS, certificates, related infrastructure, malware families, sandbox observations, sightings, and other provider context. Values returned by providers can also be used as pivots for follow-up searches inside MANTIS.

## History Lookups

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/8c901b0d-035c-40e2-b9e0-381bab7084cd" />

History Lookups keeps a local record of previous MANTIS searches. It is useful when returning to an IOC investigated earlier or checking what information was available during a previous lookup.

The same section also contains **AI Reports**, where reports generated by MANTIS AI can be reopened or removed.

## Infrastructure research workbenches

Infrastructure research is split into focused views rather than one overloaded screen:

- **Infra Search** runs provider-backed infrastructure queries from IOC Search.
- **OpenDir Hunt** shows open directories that threat intelligence or a provider connects with attacks, with a Directory Brief, listed files, history, comparison and bookmarks. Hosts are contacted only after a confirmation.
- **C2 Hunting Catalog** manages reusable provider queries and C2 framework playbooks.
- **C2 & Tool Exposure** executes editable passive queries for curated C2, phishing, malware, security-tool, and AI red-team profiles and stores observations for later IOC searches.
- **Data Feeds** synchronizes the feed catalog, enables or disables sources, refreshes Kaspersky feeds, syncs the daily **exposed AI agent** tracker from offensive.agency (data by ONYPHE), synchronizes **NetAPI / NetAPI Nightwatch** feeds (CC BY 4.0), and maintains the keyless **Offensive AI Intelligence** aggregated and curated datasets with snapshots, changes, statistics, and full-record exports.
- **Infra History** reopens your Infra Search investigations without new provider requests.

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/c3cfecad-585b-4fd2-8e5b-6bdead1f8cb1" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/ae46af29-c4de-41b6-be18-fa87612ad6bf" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/a312eb99-5938-437b-b043-2a1b97a00ac4" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/0c0fadaa-e9ea-466d-bb4e-e3b1a4c55cec" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/fbf3dffe-0df5-414e-82ad-f3600d259abd" />

The **Infrastructure Hunt Engine** enables proactive adversary infrastructure tracking, C2 discovery, and network asset correlation:

- **Hunter Deck Feature Extraction**: Ingests seed indicators (IP, domain, ASN, CIDR, or certificate SHA-256) and extracts high-fidelity fingerprints including JA4/JA4X, JARM, SSL/TLS certificate attributes, HTTP server banners, Favicon MurmurHash3 (MMH3), HTML `<title>` tags, and open port profiles.
- **Shared Services**: Names public DNS resolvers and other documented shared services, and marks hosts on content networks as possibly shared. Other cloud hosts stay unclassified.
- **Curated C2 Hunting Playbook Catalog**: Ingests over 1,000 proven hunting queries for major C2 frameworks (**Cobalt Strike**, **Sliver**, **Havoc**, **Metasploit**, **Mythic**, **PoshC2**, **Brute Ratel**, **ShadowPad**, **AsyncRAT**, **Redline Stealer**) across Shodan, Censys, FOFA, Netlas, URLScan, and Etugen.
- **Multi-Engine Correlation & Preview**: Looks up the seed first and states the highest number of requests, then sends one search to each selected engine.
- **Evidence instead of Scores**: States for each host which searched values its record shows, who reported them and when. A shared fingerprint is a lead, not proof of a common owner, malicious use or a threat actor.
- **Investigation Page**: Shows an overview of the seed and five tabs for summary, observations, relationships, searches and sources. Permitted hosts can be exported to CSV/JSON. The API saves persistent hunts in `backend/data/infra_hunts.db`. Hunts run only when a person starts them.
- **C2 Hunting Catalog**: Search and filter by engine and category, including AI Red Team console, certificate, and favicon pivots across Shodan, FOFA, Censys, ZoomEye, Netlas, and urlscan. Copy or open a query, and add, edit, or delete queries in the editor. Built-in changes and custom queries persist in `backend/data/c2_query_edits.db` across source catalog rebuilds.
- **C2 & Attack Tool Exposure**: Check 40 curated C2, phishing, malware, security-tool, and AI Red Team profiles against configured Shodan, FOFA, Censys, ZoomEye, and Validin searches. The twelve AI Red Team profiles cover ARTEX, CyberStrikeAI, CyberStrike, PentAGI, Strix, ScopeWeaver, Agent Zero, RedAmon, Cairn, Xalgorix, Decepticon, and redcell. CLI-only frameworks without a defensible passive internet fingerprint are excluded from Exposure. The Shodan-led expansion draws from the local hunting catalog, favoring specific panel, certificate, product, and content signals; favicon matches need corroboration. View, copy, add, edit, or delete the exact provider queries from each profile. The default Shodan check saves one page of up to 100 matches per query and displays Shodan's reported total separately; the evidence view can explicitly retrieve up to ten pages per query (additional pages consume Shodan query credits). On-demand checks save host observations in `backend/data/exposure_monitor.db`; historical IP and domain leads appear as a local source in IOC Search. Matches are indexed leads, not proof of malicious operation or live C2 totals.

Detailed guide: [Infrastructure Hunting Guide](docs/infrastructure-hunting.md).

## Today's Intelligence

Today's Intelligence provides a consolidated view of recent security activity collected by MANTIS.

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/2feee281-b5c3-4e3f-9900-0c8197bdc382" />

The page brings together **CTI articles, exploited vulnerabilities, newly published PoCs, ransomware activity, regional signals, social intelligence, NetAPI Nightwatch honeypot attack activity (CC BY 4.0), and exposed offensive-AI agent consoles** in the tabs Overview, Threat Activity, Research and Sources (tracker data by ONYPHE via offensive.agency). Results can be filtered by source, severity, country, ransomware group, and collection period (`Today`, `24H`, `48H`, `7D`, `30D`).

MANTIS collects the page once a day and stores it, so later visits open at once. Click **Refresh** to collect again.

For a faster review, MANTIS AI can summarize the collected items into a daily brief or generate a more structured intelligence report.

## Threat Actors

Threat Actors provides a searchable reference for known threat actors and activity clusters.

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/23fd3ec2-5047-4802-8291-dd1cd9edc3a0" />

The dataset currently includes information from **MISP Galaxy, 360.net, Microsoft, Tidal Cyber, surveillance-vendor datasets, and Kaspersky TIP**. Profiles may contain aliases, descriptions, references, associated malware or tools, and other names that can be pivoted back into MANTIS searches.

This view is mainly intended for attribution research and for adding actor context while investigating a campaign.

## Malware & Tools

Malware & Tools is a searchable reference for malware families and tooling seen in threat activity.

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/afdbb67a-1b1f-4228-be80-bf49d3bbc45b" />

Source, type and platform are separate filters. Types include **RATs, ransomware, botnets, Android malware, RMM tools, stalkerware, exploit kits, cryptominers, and TDS**, with additional data from MISP Galaxy and Malpedia.

An entry can be used as a starting point for further research into related reports, indicators, samples, YARA rules, and infrastructure.

## Ransomware Intelligence

Ransomware Intelligence tracks ransomware and extortion activity from several public intelligence sources.

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/2014936e-0fec-402d-a9b1-98575c2fecb2" />

It covers **recent victims, ransomware groups, activity trends, affected countries and sectors, ransom notes, cryptocurrency wallets, infrastructure, detection IOCs, and watchlist matches**.

Data is collected from sources including **RansomLook, Ransomware.live, and ThreatLabz ransomware notes**, then exposed through a common interface for monitoring and investigation.

## YARA

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/9cf7f050-7d97-46f1-b39f-06664fe93be2" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/7bfb482f-f5d5-4cbd-acaa-0a25c5a18630" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/723fdfc0-e6f2-4444-b041-f6cb5838b584" />


The YARA section provides three separate workflows:

- **Rule Explorer** — search and browse rules from local and synchronized YARA repositories.
- **Sample Scanner** — scan a sample against selected rule collections.
- **Rule Workbench** — write, validate, test, and save YARA rules.

The workbench supports individual files, paths, uploaded samples, and local corpora for testing. MANTIS AI can also explain existing rules, inspect validation errors, and suggest fixes while developing a rule.

## Similarity

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/be062e3f-0a9d-4ad4-9554-7f9c2209722f" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/259b414e-adbc-4602-96c9-e13ee53ae6b6" />

Similarity is used to compare malware samples against previously defined malware or threat-actor entities.

Analysts can create entities, attach reference samples, extract static features, and compare new samples against the stored dataset. Features can include **strings, imports/APIs, functions, basic blocks, and other static characteristics**, with optional IDA/Hex-Rays-derived data when available.

The goal is not to automatically attribute a sample. The comparison exposes shared characteristics and similarity evidence that can support manual malware clustering and attribution analysis.

## AI Binary Analysis Lab

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/eb59a176-5077-4370-a994-cc714c6479ea" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/dac37836-0222-4258-9142-c3ee8fec11ed" />


The **AI Binary Analysis Lab** provides an integrated reverse-engineering workbench within MANTIS. It supports native binaries (PE, ELF, Mach-O), disassembler databases (IDA `.idb`/`.i64`, Ghidra `.gzf`/`.gpr`), and managed .NET assemblies (`EXE`/`DLL`).

- **Dual Disassembler Backends**: Runs native binaries through headless **IDA Pro** (`idat64`) or headless **Ghidra** (`analyzeHeadless`) with automatic engine detection and backend selection under Engine Settings.
- **Go and .NET Support**: Integrated **GoReSym** restores stripped Go function names, package paths, and types; **ILSpy** (`ilspycmd`) decompiles .NET assemblies into clean C# source trees, metadata, and resources.
- **AI Semantic Renaming**: Renames functions and local variables into meaningful descriptive identifiers while preserving original virtual addresses for easy disassembler correlation.
- **Autonomous Investigation**: Optional multi-pass autonomous analysis loop investigates capabilities (persistence, anti-analysis, C2 beacons, credential dumping) and traces data flow between functions.
- **Optional Sandbox Intelligence**: With separately configured keys, submit samples to Triage or Kaspersky Sandbox, check or explicitly submit to VirusTotal, request Kaspersky similarity, preserve raw evidence, and generate a correlated AI report. These options are off by default and send a hash or sample to an external service.
- **AI Workspace Bundle**: Generates offline workspaces containing decompiled code, CFGs, linear disassembly, structured JSON catalogs (functions, variables, strings, imports, exports), and agent instruction prompts (`AGENTS.md`).
- **Multi-Format Reporting**: Generates interactive HTML, Markdown, and downloadable PDF reports with executive summaries, MITRE ATT&CK taxonomy mapping, and YARA signature recommendations.
- **Job Navigation**: Multi-tab job inspector features `Queue`, `Analysis`, `Functions`, `Variables`, live streaming `Disassembler Log` (with noise filtering and auto-scroll), `Reports`, `Events`, and an interactive `Artifacts` tree.
- **Case Handoff**: **Add to Case** links an analysis, and the network indicators you select, to an investigation in Case Manager. **Start AI Session** opens a MANTIS AI session about the sample, which is not a Case Manager case.

Detailed guide: [AI Binary Analysis Lab Documentation](docs/ai_binary_lab.md).

### Binary Reversing and Malware Repository

**Binary Reversing** opens on per-sample analysis history and loads a reversing workspace only after the analyst selects a file. Analysts can browse functions, strings, imports, syntax-highlighted decompiled code and assembly in JetBrains Mono, copy addresses, attach function notes, and permanently delete finished analyses with their stored workspaces. A new binary can also be submitted for extraction using Auto, IDA, or Ghidra; availability is checked against installed engines and unavailable choices are disabled. The page shows upload and analysis progress plus recent engine events before adding the result to history.

**Malware Repository** is the local sample store. It supports multi-file upload, search and filtering, editable metadata and tags, sample details, deletion, password-protected ZIP download, and one-click staging into Binary Lab. Files remain local to the MANTIS backend.

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/1671900d-9774-4ef2-8bdf-18c7034878f4" />

## Sample Downloader

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/bb4fb390-2603-4a79-b9bc-e5c7ba3116a2" />

The **Sample Downloader** checks up to 50 hashes (MD5, SHA-1, SHA-256) and downloads the samples for analysis in an isolated environment. You choose the repository:

- **VirusTotal**: any key can check hashes. Downloads need a VirusTotal Premium plan.
- **MalwareBazaar**: checks and downloads need the free abuse.ch Auth-Key. No VirusTotal key is needed.

Samples are saved in a protected archive by default (password `infected`). MANTIS never opens or runs them.

Detailed guide: [Sample Downloader Guide](docs/vt_bulk_downloader.md).


## CTI Articles

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/ca407f3f-b8af-4ccc-8b52-f9bc46583cd8" />

CTI Articles is MANTIS's local library of threat-intelligence reporting.

Configured RSS feeds are periodically collected and stored locally together with article metadata and extracted indicators. Analysts can search the archive, filter by source or category, enable or disable feeds, and manually trigger feed synchronization.

Articles can be opened directly inside MANTIS, and MANTIS AI can summarize longer reports into shorter investigation notes.

## Country & Industry Reports

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/152a7bd0-ce4e-4df3-83f0-06fffd3a7e42" />

Country & Industry Reports builds report indexes from locally collected CTI articles. It groups tagged articles by country or industry, opens the supporting article set, and can generate a focused brief. When configured, AI-assisted tagging processes untagged articles in batches.

## Vulnerability Intelligence

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/d2f83a68-69c5-4e21-b9d5-d3a1ce816ee8" />

Vulnerability Intelligence focuses on the information around a vulnerability rather than just the CVE record.

It combines **PoC availability, trending exploit repositories, CISA KEV data, severity information, references, and OSV malicious-package intelligence**.

For a single CVE, MANTIS loads affected versions, advisories and the change history from **NVD**, and exploitation reports from **VulnCheck KEV** when a token is saved.

This makes it easier to answer practical triage questions such as whether public exploit code exists, whether exploitation has been observed, and what technical references are available for further analysis.

## AOF Intelligence

AOF Intelligence (Agentic Offensive Framework Intelligence) is a dashboard for offensive AI frameworks: observed infrastructure, incident indicators, artifacts, detection rules and research from [Offensive AI Intelligence](https://fareedfauzi.github.io/offensive-ai-intel/). It only reads published data.

## X Monitoring

<img width="1920" height="945" alt="659167119-d70952d4-c06c-4e0e-b2fa-50a58d2134bb" src="https://github.com/user-attachments/assets/118f81d9-9615-46a6-83ac-7343b6b18869" />

X Monitoring follows selected security researchers, threat-intelligence accounts, and other monitored X/Twitter sources.

Accounts can be added, edited, removed, categorized, and refreshed from the interface. Collected posts can then be reviewed for indicators and investigation context.

The monitor is mainly used to catch information that often appears on social media before it reaches a formal CTI report: **new vulnerabilities, PoCs, malware campaigns, infrastructure, threat-actor activity, and researcher findings**.

## Breach Monitoring

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/60540139-7e84-48a2-b190-bd3207f3bb27" />

Breach Monitoring collects information about publicly reported breaches, leaks, and credential exposure.

It combines breach feeds with **RecentBreaches, DataBreach.watch, Have I Been Pwned breach metadata, Infostealers Stats, and Leak-Lookup**. Depending on the source, analysts can review breach names, affected domains, dates, exposed data types, and other available metadata.

Search functions are also available for supported identifiers such as domains, email addresses, usernames, and IP addresses.

## Credential Stealer

Credential Stealer ingests stealer-log folders and uploaded archives, or synchronizes configured Telegram channels. It provides overview statistics, searchable credential records, source-level controls, batch deletion and export, a corporate asset watchlist, and ingestion/harvester job tracking. An unrecognized-file queue and AI-assisted parser studio let analysts test and save custom parsers without changing the built-in parser set.

<img width="1355" height="662" alt="image" src="https://github.com/user-attachments/assets/ea79cb55-b14d-4e8b-8505-9a46cddf39f6" />

<img width="1341" height="875" alt="image" src="https://github.com/user-attachments/assets/707b525e-82aa-4640-8447-263d3b6d6064" />


## Exposure Management

Exposure Management compares the assets and software of an organization with the vulnerabilities, articles, ransomware claims and malicious packages that MANTIS already holds. It reads inventory files and your own Nuclei, Nmap and SARIF results, explains each match, and tracks the findings. It never scans, and it uses no AI.

Detailed guide: [Exposure Management Guide](docs/exposure-management.md).

## Case Manager

Case Manager collects an investigation in one workspace with seven tabs: Overview, Indicators, Samples, TTPs, Evidence, Visualizations and Activity. The IOC Registry holds the indicators that cases share. Assessment and description belong to the shared indicator, and the context note belongs to one case.

- **Add to Case** is available in IOC Search, AOF Intelligence, Ransomware Intelligence, CTI Articles, Vulnerability Intel, Malware Repository, AI Binary Analysis Lab, Binary Reversing, Threat Hunting Library, SIGMA, YARA and Visualization Tools. MANTIS never adds records by itself.
- **Generate Report** creates an editable Markdown report, which can be printed or saved as PDF. An AI draft is optional and asks before it sends case text to the provider.
- On Team Server all analysts can view and edit cases. Only administrators can permanently delete cases and shared indicators. A visualization stays private until its owner links it to a case.

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/67895138-93a0-4d1e-8c26-377b41bfae0d" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/2c7aeaf3-da46-42d5-9216-495b10ed18e9" />


## Telegram Toolkit

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/7e3aa027-fce2-4ef5-b10a-72423fc9b270" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/d3fc148a-0898-4c0f-8fba-589434ced32b" />

Telegram Toolkit provides several utilities for collecting and reviewing threat intelligence from Telegram.

**Channel Monitor** uses an authenticated MTProto session to follow configured channels, including sources related to threat actors, hacktivism, ransomware leaks, stealer logs, malware distribution, and CTI.

**Telegram Auth Settings** manages the MTProto session used by the monitor.

**Bot Info** retrieves available information about a Telegram bot from a supplied bot token.

**Dump Messages** collects messages available to a bot and exposes the returned messages and artifacts for analysis.

## Discord C2 Dump

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/b600aac3-84dd-4596-bfb1-6b208c63a706" />


## Threat Hunting Library

The **Threat Hunting Library** collects original queries from configured public GitHub repositories. It indexes supported native query files and identifiable queries in Markdown, YAML, JSON and TOML. Identical query text is stored once with every source reference preserved. The library supports search, facets, repository management, synchronization history, and AI-assisted native query conversion through the existing Query Converter. Source metadata is shown separately from inferred platform, category and telemetry labels.

The five initial repositories synchronize automatically on startup and daily; manual sync is available from the UI. Synchronization uses Git's public HEAD check and streamed repository ZIP archives, without the GitHub API or a token. Unchanged revisions skip the archive download; changed files are identified and indexed by local hashes. Download and indexing stages appear in the shared progress view. Previous indexed data remains available if an archive fails. Repository license information is read from license files when recognizable; original source URLs are preserved. AI conversion requires a configured MANTIS AI provider.

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/52d778f5-c159-42cd-a4c5-9095e240b02c" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/11b0b16a-de45-4e71-a12c-a674d1d62bea" />


## SIGMA

The SIGMA workspace includes **Rules Explorer**, **Rules Stats**, **Emerging Threats**, **MITRE ATT&CK**, **Convert to Query**, and **Manager**. It searches and validates synchronized rules, maps rules to ATT&CK and emerging CVE context, converts rules through pySigma or an optional AI repair/conversion path, synchronizes repositories, manages custom sources and rules, clones rules, and exports custom content.

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/d8686a42-953b-47e3-b6e1-95b88e4ee60b" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/27396835-29ba-4f8a-b7b6-c29ff465d0f9" />


## Drawing and report-building tools

The drawing area contains a template-backed cyber diagram editor, flowchart and mind-map editors, a geographic map chart, a data chart creator with CSV/TSV import, and Mermaid and Markdown viewers. These tools run in the browser and are intended for investigation notes, reporting, and presentation-ready visual output.

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/537ecb8a-817e-43ec-b955-a62457ea3ff3" />

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/7e038f97-6d38-4d31-a7c0-59ce7b8ef967" />


## Settings

Settings centralizes operational configuration. **API Keys** manages provider credentials, **GitHub Repos** stores repositories used by GitHub threat-intelligence searches, and **MANTIS AI** configures provider/model/timeout and connectivity. **Analysis Tools** manages supported reverse-engineering dependencies. Team Server administrators also receive **Deployment Mode** and **Users & Team** controls. Feed catalog controls live in the separate **Data Feeds** workbench.

<img width="1920" height="945" alt="image" src="https://github.com/user-attachments/assets/70de24f5-3715-4f4a-9bbd-df095a1ca05e" />



## Backend Modules

| Module | Purpose |
| --- | --- |
| `backend/main.py` | FastAPI app, route registration, startup tasks, static frontend serving. |
| `backend/intel_query.py` | IOC provider adapters, source metadata, normalization, lazy provider helpers. |
| `backend/ai_service.py` | AI settings, chat, summaries, pivots, agent runs, audit, attribution/correlation wrappers, YARA AI wrappers. |
| `backend/ai_case_service.py` | AI case DB, evidence extraction, source execution, AEAD run, reports, exports, related cases. |
| `backend/ai_case_agent.py` | Case hypothesis analysis and next-step planning. |
| `backend/ai_pivot_registry.py` | Passive pivot archetype registry. |
| `backend/ai_pivot_policy.py` | Pivot validation, duplicate/noise rejection, safety bounds. |
| `backend/ai_source_router.py` | Source inventory, source priority, source role, next-source planning. |
| `backend/ai_correlation.py` | Entity feature extraction, overlap evidence, contradiction handling, relationship classification. |
| `backend/ai_attribution.py` | Candidate normalization, evidence scoring, contradiction severity, confidence bands. |
| `backend/ai_yara_assistant.py` | YARA parsing, explain, error analysis, safe fix suggestions, auto-fix validation. |
| `backend/yara_*.py` | YARA repo discovery, engine compilation, scanning, workbench validation/save/test support. |
| `backend/sample_similarity/` | Sample similarity: families, multi-format extraction (PE/ELF/Mach-O/.NET/Go/PyInstaller), scoring and routes. |
| `backend/binary_lab.py` | Binary Lab job adapter, dual IDA/Ghidra headless dispatch, GoReSym, ILSpy, progress events, artifacts, and case bridge. |
| `backend/infra_hunt_service.py` | Infrastructure hunt engine, seed observations with provenance, comparison of candidates, shared-service context, graph generation, persistent hunts. |
| `backend/c2_hunting_catalog.py` | Curated C2 framework hunting playbook catalog and multi-engine query generator. |
| `backend/exposure_monitor.py` | Passive C2/tool exposure profiles, editable queries, provider execution, and saved observations. |
| `backend/opendir_hunt.py` and `backend/opendir_routes.py` | Open-directory searches, confirmed direct checks, snapshots, changes, reviews and bookmarks. `opendir_intel.py` makes the evidence view, the scopes and the Directory Brief. `opendir_owner_migration.py` adds owners. |
| `backend/omni_idb/` | Binary analysis engine modules. |
| `backend/omni_runtime/scripts/` | Vendored IDAPython, authentication, workspace, and report scripts. |
| `backend/malware_db.py` | Local malware sample storage, metadata, staging, deletion, and encrypted download archives. |
| `backend/ti_cases.py` and `backend/ti_cases_routes.py` | TI case, IOC, sample, relation, note, and MalwareBazaar workflows. |
| `backend/credential_stealer.py` | Stealer-log ingestion, credential records, watchlists, Telegram/local sources, jobs, and custom parsers. |
| `backend/discord_c2_dump.py` and `backend/discord_c2_routes.py` | Discord guild inspection, resumable evidence collection, message search, attachments, and job state. |
| `backend/sigma_*.py` | SIGMA repository sync, rule validation/search, statistics, ATT&CK/emerging views, conversion, and custom-rule management. |
| `backend/threat_hunting_library.py` and `backend/threat_hunting_library_routes.py` | Public repository sync, query extraction/deduplication, search facets, history, and conversion. |
| `backend/intel_reports.py` | Country/industry article tagging, indexes, detail views, and brief generation. |
| `backend/todays_intelligence.py` | Daily intelligence aggregation and health/source rollups. |
| `backend/ransomware_monitor.py` | Ransomware victim/group/trend/region/note/crypto aggregation and watchlist. |
| `backend/cti_*.py` | CTI feed configuration, collection, extraction, DB access, and query helpers. |
| `backend/tg_*.py` | Telegram bot investigation, MTProto auth, channel monitor, target matching. |
| `backend/x_monitor.py` | X/Twitter account monitor and post categorization. |
| `backend/breach_watcher.py` | Breach RSS, HIBP, Infostealers Stats, and Leak-Lookup integration. |
| `backend/ransomware_intel.py` | Ransomware claims joined across sources, group identities, notes and wallets. |
| `backend/cve_enrichment.py` | NVD and VulnCheck details for one CVE, cached for a day. |
| `backend/pocindex_mod.py` | CVE/PoC/KEV/OSV vulnerability intelligence helpers. |

## API Surface

The backend exposes these main API families:

- `/api/query/{hash,domain,ip,url,keyword,infra}`: Core IOC lookups.
- `/api/meta/*`: Source metadata, startup status, tags, malware names.
- `/api/ai/*`: AI settings, chat, tools, audit, agent, cases, reports, correlation, attribution, YARA AI, Today's Intelligence AI.
- `/api/infra-hunts/*`: Infrastructure hunt preview, execution, C2 playbooks, Etugen templates, provider readiness, persistent hunts CRUD, run history, signature packs.
- `/api/opendir/*` and `/api/exposure-monitor/*`: Open-directory hunts/evidence/bookmarks and passive C2/tool exposure queries/results.
- `/api/binary-lab/*`: Engine status, settings, tool file selection, job management (upload/path), cancel/resume/delete, catalogs, disassembler logs, artifacts, ZIP export, CTI case bridge.
- `/api/binary-reversing/*` and `/api/malware-db/*`: Manual reversing data/notes and the local malware sample repository.
- `/api/vt/download` and `/api/vt/download/zip`: Single binary stream and AES-encrypted ZIP batch sample downloads.
- `/api/vt/hunting/*` and `/api/vt/retrohunt/*`: Livehunt status/rulesets/notifications and Retrohunt job lifecycle/matches.
- `/api/misp-galaxy/*` and `/api/ktip/*`: Threat actor, malware/tool, and Kaspersky TIP knowledge.
- `/api/yara/*`: Rule search, rule source, scan, validate, workbench save, corpus tests, upload/path tests.
- `/api/sigma/*`: Repositories, rules, statistics, emerging threats, ATT&CK mapping, validation, conversion, templates, custom sources, cloning, and export.
- `/api/similarity/*`: Dashboard, entities, samples, compare, progress, settings, IDA path selection.
- `/api/cti/*`: Articles, search, article detail, AI summary, source/category CRUD, sync.
- `/api/intel-reports/*` and `/api/todays-intelligence*`: Country/industry report indexes and briefs, daily rollups, AI briefs, and AI reports.
- `/api/poc/*` and `/api/osv/*`: PoC/KEV stats, trends, search, OSV recent/query/package data.
- `/api/ransomware-monitor/*`, `/api/rwlive/*`, `/api/ransomlook-*`: Ransomware activity and provider-specific details.
- `/api/tg/*`: Telegram bots, messages, discovery, artifacts, stream, channel monitoring, targets.
- `/api/discord-c2/*`: Guild inspection, background collection, messages, jobs, cancellation, channels, names, and downloaded attachments.
- `/api/x-monitor/*`: X/Twitter monitor dashboard, accounts, refresh.
- `/api/breach-watcher/*`: Breach feed, HIBP, Leak-Lookup, stats.
- `/api/credential-stealer/*`: Sources, uploads, credentials, exports, watchlists, jobs, parsers, unrecognized files, and sync controls.
- `/api/ti/*`: Cases, shared IOCs, case notes/relations, attached samples, and MWDB lookups/downloads.
- `/api/hunting-library/*`: Repository management/sync, query search, platform facets, history, and conversion.
- `/api/feeds/*`: Threat feed catalog and source toggles.
- `/api/auth/*`, `/api/user/keys*`, `/api/config/deployment*`, and `/api/staging/*`: Team authentication, user administration, encrypted per-user keys, deployment mode, and shared staging.

## Intelligence Sources

MANTIS mixes built-in local datasets, keyless public lookups, and optional API-backed providers. Configure keys in **Settings -> API Keys** or environment variables where supported.

The bundled Malpedia YARA Signator rules are by Felix Bilstein and distributed under
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
[Upstream rules](https://github.com/malpedia/signator-rules).
The bundled YARAify rules retain their original authors and per-rule license notices.
[YARAify licensing and sharing](https://yaraify.abuse.ch/faq/).

### Free or local sources

- CTI Articles local corpus
- MISP Galaxy and local galaxy JSON
- YARA local rules, YARA Forge, Elastic YARA
- crt.sh certificate transparency
- RIPEstat
- SANS ISC
- OpenPhish and PhishStats
- ORKL CTI
- Malware.News
- RansomLook.io
- ThreatLabz ransomware notes
- Common Crawl and Internet Archive/Wayback lookups
- Telegram local databases
- X Monitoring local cache
- Breach RSS sources
- PoC/KEV/OSV local indexes

### Optional API-backed sources

- VirusTotal
- Abuse.ch: ThreatFox, MalwareBazaar, URLhaus, YARAify
- AlienVault OTX
- AbuseIPDB
- URLScan.io
- Hatching Triage
- Hybrid Analysis
- MalShare
- Kaspersky TIP
- Shodan
- Censys
- Silent Push
- Driftnet
- Validin
- Pulsedive
- FOFA
- DNSDumpster
- GreyNoise
- NetAPI / NetAPI Nightwatch (free keyless threat feeds, reputation checks, newly registered domain search; optional API token for domain metadata & reverse IP — CC BY 4.0)
- LeakIX
- ThreatBook Community (IP addresses)
- Ransomware.live PRO
- GitHub
- Twitter/X via the Official X API (X Monitoring)
- RecentBreaches
- DataBreach.watch
- Leak-Lookup

## Setup

### Requirements

- Python 3.10 or newer is recommended.
- A modern browser.
- Optional native dependencies for some features:
  - `ssdeep` requires libfuzzy headers and is not installed by default.
  - IDA/Hex-Rays is optional for richer similarity extraction.
  - Telegram MTProto monitoring requires Telegram API credentials.

### Windows

```cmd
run.bat
```

`run.bat` uses **Workstation Mode** by default. Use `--reconfigure` when you want the interactive mode prompt, or pass `--server` / `--workstation` directly. The selected mode is saved to `.env`.

By default, `run.bat` starts FastAPI at:

```text
http://127.0.0.1:9999
```

You can override the port or deployment mode directly:

```cmd
set MANTIS_PORT=8000
run.bat --server          # Launch in Team Server mode
run.bat --workstation     # Launch in Workstation mode
run.bat --reconfigure     # Re-run first-time setup prompt
```

Useful launch flags and environment variables:

- `--server` / `-s`: Force Team Server deployment mode.
- `--workstation` / `-w`: Force Local Workstation mode.
- `--reconfigure` / `--setup`: Re-prompt for deployment mode.
- `MANTIS_MODE=workstation|server`: Set deployment mode in `.env` or shell.
- `MANTIS_SKIP_DEPS=1`: Skip dependency checks.
- `MANTIS_FORCE_DEPS=1`: Force `pip install -r requirements.txt`.
- `MANTIS_RELOAD=1`: Start Uvicorn with reload for development.
- `MANTIS_YARA_STARTUP_BUILD=1`: Build YARA repos during backend startup.

For a Windows team server, use `run.bat --server`. There are no separate Windows Server launcher or authentication-test scripts in the current repository.

### Linux

```bash
chmod +x start_linux.sh
./start_linux.sh
```

You can pass `--server` or `--workstation` directly:

```bash
./start_linux.sh --server
```

The Linux script creates/uses `backend/venv`, installs dependencies, prompts for deployment mode on an interactive first run, and starts the backend service. A non-interactive first run defaults to server mode. `MANTIS_HOST` and `MANTIS_PORT` can override the mode-specific defaults.

### Manual development run

```bash
pip install -r requirements.txt
python -m uvicorn main:app --app-dir backend --host 127.0.0.1 --port 9999
```

---

### Updating

Stop MANTIS, run `git pull` and `pip install -r backend/requirements.txt`, then start it again. Your data and settings stay in place. See [UPGRADE.md](UPGRADE.md) for backups and recovery.

## Deployment Modes (Workstation vs. Team Server)

MANTIS features a dual-mode engine designed to seamlessly support both standalone analyst workstations and multi-user internal team servers:

| Capability / Behavior | **Workstation Mode** (Default) | **Team Server Mode** |
| :--- | :--- | :--- |
| **Primary Environment** | Personal analyst laptop or desktop | Shared team server (Linux or Windows VM) |
| **Network Interface** | Linux defaults to `127.0.0.1`; the current Windows launcher binds Uvicorn to `0.0.0.0` and opens `127.0.0.1` locally | Defaults to `0.0.0.0` for team access |
| **Host File Pickers** | Native Windows file & folder dialogs active | Native dialogs disabled to prevent server deadlocks |
| **Reverse Engineering Tools** | Analyst inputs path or browses locally | Server auto-detects from `backend/data/tools/` or `PATH` |
| **Malware Samples Input** | Local file browsing or web drag-and-drop | Web drag-and-drop or `data/staging/samples/` dropdown |
| **Stealer Logs Input** | Local folder browsing | Shared drop zone in `data/staging/stealer_logs/` |
| **Browser Behavior** | Automatically launches local browser | Headless server; displays access URL |

### Server Directory Structure & Drop Zones

When set up in **Team Server Mode**, MANTIS provisions a standardized server directory tree under `backend/data/`:

```text
backend/data/
|-- tools/                        # Pre-installed binaries & decompilers (Auto-discovered)
|   |-- ida/                      # Place idat64 / ida64 / idal64 here
|   |-- ghidra/                   # Place Ghidra root or analyzeHeadless here
|   |-- goresym/                  # Place GoReSym executable here
|   `-- ilspycmd/                 # Place ilspycmd executable here
|-- staging/                      # Shared team drop zones (Mounted via SFTP / SMB)
|   |-- samples/                  # Drop malware binaries here (auto-listed in Binary Lab)
|   `-- stealer_logs/             # Drop logs & combos (.zip, folders) here (auto-listed in Credential Stealer)
`-- workspace/                    # Sandboxed per-job analysis outputs
```

### Multi-User Authentication & Personal API Key Vaults

In **Team Server Mode**, MANTIS enforces multi-user access with private, encrypted per-analyst API key vaults:

- **Authentication & Roles**:
  - Secure login with PBKDF2-HMAC password hashing and signed session tokens.
  - **Admin**: Full access, user account provisioning, server deployment configuration.
  - **Analyst**: Full investigation workbench, IOC enrichment, and personal key vault.
  - **Zero Default Password**: On first server bootstrap (when no admin account exists yet), MANTIS autogenerates a fresh secure random administrator password and prints it once in the terminal console. Passwords are stored hashed in `backend/data/mantis_auth.db` and are never written in plaintext to `.env`.
  - **Admin Password Reset**:
    - **In Web UI**: Open **Settings &rarr; Team Management** and click **Change My Password** (updates the PBKDF2-HMAC hash in `mantis_auth.db` and revokes existing sessions).
    - **From Terminal / CLI**: Run `python backend/auth_service.py --reset-admin [new_password]` anytime from the server shell.
    - **Bootstrap via Environment**: Set `MANTIS_ADMIN_PASSWORD=your_custom_password` (min 8 characters) for initial bootstrap, then unset it once created.
- **Personal Encrypted Key Vault & Credential Evidence Encryption**:
  - Each analyst configures their own API keys (VirusTotal, Shodan, Censys, OpenAI, etc.) in **Settings &rarr; API Keys**, encrypted at rest with **AES-256-GCM** using `MANTIS_SECRET_KEY`.
  - Analysts cannot view, access, or burn each other's quota.
  - Credential Stealer evidence passwords are encrypted at rest (`enc:v2:`) using a dedicated 256-bit data key (`MANTIS_CS_DATA_KEY` env var or auto-generated `backend/data/credential_stealer.key`), independent of `MANTIS_SECRET_KEY` so session-secret rotation and backup/restore do not break decryption. Administrators can migrate legacy plaintext or `enc:v1:` rows in place via `POST /api/credential-stealer/credentials/migrate-encryption`.
- **Zero Friction for Workstations**:
  - In **Workstation Mode**, authentication is automatically bypassed with a local analyst profile, preserving the seamless local PC experience.

### Deployment controls in the web UI

In Team Server mode, administrators can open **Settings -> Deployment Mode** to inspect server directories, staging counts, tool discovery, and the active mode. For initial selection or a workstation-to-server change, use the launcher flags (`--server`, `--workstation`, or `--reconfigure`) or set `MANTIS_MODE` before startup.

## Configuration

Most analyst-facing settings are available in the web UI:

- **API Keys**: Provider credentials; in Team Server mode these are stored in each analyst's encrypted vault.
- **GitHub Repos**: Repository list used by GitHub threat-intelligence searches.
- **MANTIS AI**: Provider, model, timeout, executable/SSO options, and connectivity test.
- **Deployment Mode**: Server-admin view of the current mode, server directories, staging counts, and reverse-engineering tool discovery.
- **Analysis Tools**: Installation or location controls for supported Binary Lab dependencies.
- **Users & Team**: Server-mode user administration and password management.
- **Data Feeds**: Catalog sync, source toggles, Kaspersky refresh, status, and export from the main sidebar.

Server-side environment variables are also supported for many providers, including `GITHUB_TOKEN`, `GITHUB_API_TOKEN`, `RANSOMWARE_LIVE_API_KEY`, `SHODAN_API_KEY`, `CENSYS_PAT`, `CENSYS_API_KEY`, `DRIFTNET_API_TOKEN`, `SILENT_PUSH_API_KEY`, `VALIDIN_API_KEY`, `ETUGEN_API_KEY`, `GREYNOISE_API_KEY`, `NETLAS_API_KEY`, `ZOOMEYE_API_KEY`, `PULSEDIVE_API_KEY`, and related `MANTIS_*` or `IOCINTEL_*` variants used by `intel_query.py`.

## Data And Generated Artifacts

MANTIS writes runtime data under `backend/data/`, including local databases, downloaded YARA rules, CTI feed data, PoC indexes, Telegram intelligence, temporary acquisition files, and generated AI reports.

Important generated paths:

- `backend/data/reports/`: Saved AI HTML reports.
- `backend/data/temp/`: Temporary acquisition/export helpers.
- `backend/data/yara-rules/`: Local and synced YARA rule sets.
- `backend/data/sigma-rules/`: Local and synchronized SIGMA rules.
- `backend/data/misp/`: MISP Galaxy data.
- `backend/data/pocindex/`: Vulnerability intelligence cache.
- `backend/data/binary_lab/`: Binary Lab uploads, output, workspaces, logs, and reports.
- `backend/data/malware_db/`: Local Malware Repository samples and metadata.
- `backend/data/discord_c2_attachments/`: Attachments downloaded by Discord C2 Dump.
- `backend/data/tools/`, `backend/data/staging/`, and `backend/data/workspace/`: Team-server tools, shared input drop zones, and job workspaces.
- `backend/data/*.db`: Runtime SQLite databases for AI cases, CTI, TI cases, Telegram/Discord, similarity, infrastructure, exposure, credential records, malware metadata, and related features.

Do not commit runtime databases or downloaded/generated feeds unless you intentionally want to snapshot them.

## Documentation

The full user guide is in [`docs/`](docs/README.md). Start with [Getting Started](docs/getting-started.md) and the [Interface Tour](docs/interface-tour.md), then the guide for the feature you need:

- [IOC Search](docs/ioc-search.md), [MANTIS AI](docs/mantis-ai.md), [Infrastructure Hunting](docs/infrastructure-hunting.md), [Offensive AI Intelligence](docs/offensive-ai-intelligence.md)
- [Threat Intelligence](docs/threat-intelligence.md), [Threat Knowledge](docs/threat-knowledge.md), [Sigma Rules](docs/sigma-rules.md), [YARA](docs/yara.md), [Similarity](docs/similarity.md)
- [Monitoring](docs/monitoring.md), [Exposure Management](docs/exposure-management.md), [Telegram Toolkit](docs/telegram-toolkit.md), [Drawing Tools](docs/drawing-tools.md)
- [AI Binary Analysis Lab](docs/ai_binary_lab.md), [Sample Downloader](docs/vt_bulk_downloader.md)
- Reference: [API Reference](docs/api-reference.md), [Data and Storage](docs/data-and-storage.md), [Security & Technical Debt](docs/security-debt.md)

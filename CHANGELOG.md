# Changelog

All notable changes to MANTIS are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - not released yet

This section covers everything since 0.1.0. The tags `v0.1.1` and `v0.2.0` had no section of their own, and their `VERSION` file still said 0.1.0.

### Known limits
- **Agentic AI is experimental.** It was tested with a stand-in and with invented evidence, not with a real model.
- External providers and enterprise accounts were tested with invented answers only.
- macOS is not verified. Docker is not supported.
- An upgrade from 0.1.0 is not verified. Upgrades from `v0.1.1` (Team Server) and `v0.2.0` (both modes) were tested.

### Added
- **Documentation**: rewritten [guides](docs/README.md) for installation, both modes, settings, every feature and common investigations, with screenshots. The website shows the new screenshots and provider logos.
- **Infrastructure and exposure providers**: use your own keys of SecurityTrails, Snusbase, LeakRadar, HackCheck, GrayhatWarfare, GitGuardian and Intruder. They were tested with invented answers only. See [the guide](docs/ioc-providers.md#infrastructure-and-exposure-providers).
- **Exposure Management, Provider Checks**: figures of leak and storage indexes for your own approved assets, with dates, earlier values and a review. Incidents of GitGuardian and issues of Intruder become findings to check. Every request follows a click, and MANTIS never asks for leaked records or secrets.
- **IOC Search and Infra Search, SecurityTrails**: current DNS records of a domain, and their history on a click.
- **Background Activity**: a clearer list with the overall progress at the top, separate groups for active, failed, waiting, completed and cached datasets, and a state for a lost connection.
- **Team Server, account menu**: name and role stay visible at the bottom of the sidebar. Everyone can change their own password there.
- **Team Server, Shared Storage**: upload progress, Cancel and Retry for each file, and a clear result when only some files were saved.
- **Analysis Tools, Verify**: runs an engine once on a few harmless bytes. MANTIS no longer calls an engine ready because it found a file.
- **CTI Articles, Kaspersky TIP Reports**: a list of the reports your subscription includes, newest first, with periods, group, type and word filters. One request serves a period. Report files are requested only after you confirm, and MANTIS keeps no copy.
- **Visualization Tools**: Focus mode, side panels that you can resize or close, Zoom and Fit in the canvas editors, one Export menu in Diagram and Flow Chart, panels for several selected nodes, undo and redo in Mindmap and Map Chart, and Ctrl+S in every studio.
- **Visualization Tools, corrections**: undo in Mindmap no longer clears the map. A template or an opened file no longer overwrites the saved document. Mermaid shows the code of the document you open. Map Chart keeps fonts, background and legend.
- **Agentic AI**: a new section in Settings that connects an optional Hermes Agent. It finds your installation, checks the version, shows what is missing and tests the connection with one harmless document. MANTIS uses a Hermes folder of its own, gives Hermes no tools, files or MANTIS keys, and installs nothing. All functions work without Hermes.
- **Agentic Malware Analysis and Agentic Threat Attribution**: with an optional Hermes Agent, on this computer or through its API server. You select the evidence, see the exact text, approve the destination and review a result in which every statement names its evidence. MANTIS marks statements without evidence and never assigns an actor by itself. Publications that repeat one original report count as one source. Before sending, the page shows the estimated tokens and which parties keep a copy. Findings go to a case only when you add them, as unverified and AI-generated.
- **CTI Articles, Structured Intelligence**: shows the words of the article behind each proposal. You select, correct, approve, reject or revoke records, link them to the Knowledge Base and add approved ones to a case. Only approved records appear in the Knowledge Base, Country Threat Landscape and Vulnerability Intel. MANTIS adds new columns and a table to the CTI database and removes nothing.
- **OpenDir Hunt, Evidence Collection**: collects files from approved folders, uploads and the Malware Repository with hashes, origin and history. It has limits, pause and resume, duplicates, static facts, case links and a manifest. MANTIS downloads nothing from open directories.
- **Infra Search, page**: compact header, findings with reason and limitation, categories in **Infrastructure**, one row for each engine and provider, and counters that add up.
- **YARA, License & Sharing**: license and sharing level of each rule. Rules with limited sharing stay out of cases, ZIP downloads and AI requests.
- **Validin**: Threat Context, and **Check Access** with the remaining queries.
- **URLScan.io**: named brands, contacted networks and popularity in an opened scan.
- **Isolated tests**: `python backend/run_isolated_tests.py` runs all tests in copies, away from your data and the running MANTIS.
- **Infra Search, intelligence**: the overview starts with findings and their sources: threat statements, services, CVEs, certificates, network and open directories. **Infrastructure** and **Search Details** replace Observations and Searches. An open directory alone is never shown as malicious.
- **Infra Search, states of sources**: a used-up quota, a rate limit, denied access, a rejected key and a missing setting have their own text and advice.
- **IOC Search, provider results**: Etugen shows actor, campaign, references and open directories. VirusTotal shows published context, registration, votes and JARM. A Pulsedive word search shows the threat, linked indicators, techniques and news. RIPEstat shows the address before its network.
- **Exposure Management**: a new page that shows which vulnerabilities, leaks and threats concern the assets of an organization, and why. Its sections are Dashboard, Assets, Assessments, Vulnerabilities, Leaks & Exposed Data, Threat Intelligence and Catalog. It imports inventories, software lists, and results of Nuclei, Nmap, SARIF and other scanners, and exports CycloneDX VEX. It uses local data only, without scans or AI.
- **Exposure Management, sources**: asset suggestions from your investigations and stealer logs, references to stolen logins without passwords, breach reports, own hosts in searches for attack tools, comparison of two assessments, a state for fixes that wait for verification, **Add to Case** after a person confirmed the record, and **Visualize**. `aem.db` gets new columns and tables. MANTIS makes a backup first and removes nothing.
- **Enterprise Threat Intelligence**: use your own CrowdStrike, Recorded Future or Google Threat Intelligence subscription. **Settings, API Keys, Enterprise Intelligence** saves the credentials encrypted, checks the connection and shows what your access includes. Their records appear in IOC Search, Threat Actors, Malware & Tools, Vulnerability Intel, Malware Analysis, CTI Articles and Today's Intelligence, always after a click or a lookup. Without credentials nothing is shown or sent. Tested with invented answers only, not with a real account.
- **Enterprise Threat Intelligence, Team Server**: an administrator can save shared credentials. Personal credentials and loaded records stay private to each account.
- **Commercial records** stay out of AI, visualizations, exports and the browser history. A case keeps a reference, and a short assessment only if you confirm that your license allows it.
- **X Monitoring, new page**: a gallery and a compact feed with pictures, account pictures, links listed once, and the extracted values of each post. Pictures load from X only after you allow it. The page says when posts are old, and shows the last answer of a provider with its date.
- **X Monitoring, labels**: links to articles are no longer counted as indicators, promotional posts have their own category, and addresses such as `192.0.2/.1` are found. Stored posts keep their labels until an administrator chooses **Update Labels**. MANTIS makes a backup first.
- **Static Triage** in Binary Lab and the Malware Repository: hashes, sections, imports, addresses and other facts about a file, without a disassembler, AI or a provider. The file is never run.
- **Binary Lab, uploads**: ZIP files with AES encryption, an optional password, and a list of the files that were not analyzed with the reason.
- **API key status**: Settings now also show keys that only the server keeps for your account, keys that are only in this browser on a Team Server, and saved keys that cannot be read.
- **OpenDir Hunt, new page**: Directories, Artifacts, Hunt History and Bookmarks. It shows only directories that threat intelligence documents or a provider reports as malicious. Unverified associations are separate, and other records are in a collapsed review area. Each directory has a timeline, a comparison of two checks, notes, and **Add to Case**. Earlier hunts open without a provider request.
- **`opendir_hunt.db`, version 3**: owners of directories, reviews and bookmarks. MANTIS makes a backup first and keeps every record. Analysts can use OpenDir Hunt on a Team Server, but only administrators can run direct checks.
- **OpenDir Hunt, Directory Brief**: for each directory what MANTIS observed, what sources report, what follows from it and what is open, without AI. It connects directories with AOF Intelligence, C2 & Tool Exposure, CTI Articles, Vulnerability Intel and the knowledge bases, and names the evidence of each match.
- **Infra History**: lists your Infra Search investigations, also lookups without a search for related hosts, with search, filters, titles and notes. Opening one shows the earlier result without a provider request. Only the owner can open, change or delete an investigation.
- **Infra Search, Add to Case**: single observations and related hosts become case evidence with their sources, times and limitations. The same record is added once.
- **Infra Search, requests**: the page shows how many requests were sent, failed or were repeated, instead of an upper limit only. It also shows the network operator with its sources and the number of records for each source.
- **`MANTIS_STORAGE_TERMS_CONFIRMED`**: providers whose records Infra Search may save, separate from exports and AI.
- **`infra_hunts.db`, version 2**: owners of hunts and runs. MANTIS makes a backup first and keeps every record. Hunts without an owner stay with administrators.
- **IOC Search, ten local sources**: new views for AOF Intelligence, C2 & Attack Tool Exposure, Local YARA Rules, MISP Galaxy, Threat Actor KB, Malware & Tools KB, Vulnerability Intel, Local RSS, CTI Articles and X Monitor, with filters, sorting, pages, sources and the age of the data.
- **IOC Search, external sources**: new views for Censys, DNSDumpster, Driftnet, Etugen, URLScan.io, Internet Archive, Common Crawl, URLhaus, PhishStats, OpenPhish, ORKL, ThreatCluster, MISP, ThreatActorUsernames, NetAPI, crt.sh, RIPEstat, RansomLook, Ransomware.live, Twitter/X and TweetFeed.
- **State of local data**: a lookup without a match says whether the local data is current, missing, out of date, loading or incomplete.
- **FOFA, ZoomEye, Netlas, LeakIX, Silent Push and Validin**: new result views with sections for services, network, certificates and history. FOFA, ZoomEye and Netlas have **Check Access** in the settings.
- **Validin**: a DNS table with filter, sorting and pages. Registrations, certificates, HTTP observations and other records load on a click with one request each.
- **GitHub**: a compact result list with text and context filters, more results on request, the remaining request limit, and **Check Repositories** for the configured list.
- **Shodan**: a new result view with services, certificates, reported vulnerabilities and history by day, and **Check Access** in the settings for plan and credits.
- **Case Manager**: a redesigned case list and a workspace for each case with Overview, Indicators, Samples, TTPs, Evidence, Visualizations and Activity. The IOC Registry has new filters, statistics and details.
- **Add to Case** in twelve modules, with one dialog for existing and new cases. Evidence keeps its source, record ID, dates and the context at the time it was added.
- **Investigation reports**: Markdown, PDF through the print dialog, and CSV or JSON for indicators. An optional AI draft is labelled and asks before case text is sent.
- **Bulk import** of indicators shows new, existing, repeated, unclear and invalid entries before anything is saved.
- **AOF Intelligence, Observations over time**: the chart was empty when saved days were not consecutive. Every saved day now has a marker, a dashed line crosses days without a snapshot, and one or no snapshot has its own message.
- **AOF Intelligence**: a new page for agentic offensive frameworks with seven tabs: Overview, Frameworks, Infrastructure, Indicators, Artifacts, Detections and Research. It has framework profiles, a local check of your own addresses, full rule text on demand, CSV export, and links to IOC Search, Case Manager, the SIGMA converter and CTI Articles. Each dataset synchronizes on its own and keeps its last good copy.
- **Vulnerability Intel**: Inspect loads weaknesses, affected versions, advisories and the change history from NVD. With a VulnCheck token it also shows exploitation reports from VulnCheck KEV.
- **API keys**: optional NVD and VulnCheck keys.

- **IOC Lookup History**: a table with source counts, status (In Progress, Done, Error, Cancelled or Unknown), search, date and status filters, sorting, pages and deletion of single entries. The newest 50 lookups of each type are kept instead of 10.
- **IOC Search, provider results**: new views for VirusTotal, ThreatFox, AlienVault OTX, Pulsedive, ThreatBook Community and Reputation Feeds, with the original response, observation times and Add to Case for single records.
- **AlienVault OTX**: search, sorting and pages for pulses, structured file analysis, and TLP for each pulse.
- **Pulsedive**: Latest and Historical Properties. Repeated and conflicting values stay separate.
- **AbuseIPDB, GreyNoise, SANS ISC and MalwareBazaar**: new result views with collection times, original responses and Add to Case. AbuseIPDB has reporting periods, single reports, categories and activity. MalwareBazaar has tabs for rules, vendors, certificates, documents and comments.
- **Kaspersky TIP**: a new result view with nine sections for files and matching views for addresses and domains, file names and paths, search and pages, and **Check Access** in the settings for token, licenses and quota. A lookup sends two requests instead of three. Similar Files and Similar Domains load on a click. Kaspersky records are not sent to MANTIS AI from any module and are left out of Save Results and AI case exports.
- **Malware.News**: a compact article list with search, categories, sorting and pages in place of one card per post.
- **Sandbox explorer**: Triage and Hybrid Analysis results in one table with filter, sorting, pages and a details window for each analysis. A selected analysis can be added to a case.
- **Sample Downloader**: MalShare for availability checks with quota, a Getting Started checklist, reasons next to unavailable actions and clearer results.
- **SANS ISC**: domains can be searched for the date SANS ISC first saw them.
- **Saved provider answers**: ThreatBook, Pulsedive, GreyNoise, SANS ISC and MalwareBazaar answers survive a restart until they expire.
- **Data Feeds**: shows why a feed is off or has no new data. Nine feeds that no longer work are switched off once and can be enabled again.
- **Contact for providers**: `MANTIS_CONTACT` adds a contact to requests to SANS ISC and GreyNoise.
- **Reputation Feeds**: hashes and URLs are searched too, and every lookup shows which feeds could answer.
- **ThreatBook Community**: SSL/TLS certificates with validity and revocation.
- **Documentation**: [IOC Search Providers](docs/ioc-providers.md) with provider coverage, the feed list and options for other ThreatBook APIs.
- **Infra Search, new page**: an overview of the seed and the tabs Overview, Observations, Relationships, Searches and Sources replace Queries, Fingerprints and Candidates. Tables have search, filters, sorting and pages. **Preview hunt** is now **Investigate**, and **Correlate candidates** is **Search related hosts**. Changed settings no longer start a lookup by themselves, and a failed search keeps the earlier result.
- **IOC Search**: a lookup summary with live counts, Cancel Lookup, Retry Failed Sources, provider search and state filters, and the actions Add to Case, Save Results and Copy Indicator in the results header.

### Security
- **Workstation, protection against websites**: another website that was open in the same browser could change data in MANTIS, and read it with a trick. MANTIS now refuses requests of other websites and of unknown host names. Use `MANTIS_ALLOWED_ORIGINS` if a reverse proxy gives your workstation another name.
- **Questions before an action**: names of files, profiles and sources are shown as text. A name with HTML in it could run a script in the browser of a colleague before.
- **Sigma Rules**: a rule request could read any file that the MANTIS process can read. It now reads only files of the rule folders.
- **CTI Articles**: a link or redirect in a feed can no longer make the server open addresses of its own network.
- **MANTIS AI**: passwords, Telegram bot tokens and Discord webhooks in the text of a page are masked before a request.
- **Team Server**: analysts no longer see buttons for administrator tasks in Sigma, YARA, CTI Articles and Telegram, only administrators change the repositories of the Hunting Library, and a ransom note belongs to its author.
- **Ransomware.live PRO**: records belong to the account and key that loaded them. Other accounts, a removed key or a refused key no longer show them, also in Country Threat Landscape and Today's Intelligence. Records of earlier versions have no owner and are not shown.
- **Leak-Lookup**: off by default, and only for domains that an administrator lists. The server returns only the names of breach databases, never records, accounts or passwords.
- **VulnCheck**: answers are saved for one account and key, and removed when access ends. Public NVD details stay shared.
- **Kaspersky feeds on a Team Server** use only the token that the administrator shares. Records of another token are hidden.
- **Keys of the server**: one switch for each provider now covers all modules, also OTX, Hybrid Analysis, Triage, Kaspersky TIP and Leak-Lookup. See [UPGRADE.md](UPGRADE.md) before you update a Team Server.
- **Error messages** of feeds, breach sources and Kaspersky no longer repeat addresses or texts of the provider.
- **Workstation on Windows listens on this computer only** (`127.0.0.1`). Before, other computers on the network could open it without a sign-in. To allow that again, set `MANTIS_HOST=0.0.0.0`. Team Server still listens on the network.
- **Team Server**: analysts no longer receive folder paths of the server. Account changes and sign-out are refused when another website sends them. The secure cookie no longer follows a header that any client can send: for an HTTPS proxy on another computer set `MANTIS_COOKIE_SECURE=true`.
- **Team Server, accounts**: the built-in Workstation identity cannot be changed or used to sign in, and one administrator who can sign in always remains.
- **MANTIS AI** no longer reads the open page of Exposure Management, OpenDir Hunt, Stealer Intelligence, Breach Monitoring and the Telegram Toolkit.
- **Binary Lab** on a Team Server: jobs, reports and sandbox results are visible only to their owner and to administrators. Waiting jobs no longer start sandbox work, and stopping a job stops it.
- **C2 & Tool Exposure** on a Team Server: records of providers without confirmed storage terms are shown only to the person who checked.
- **Vulnerability Intel, Asset Applicability**: the tab always said that no asset is tracked. It now shows the assets of the profiles you may open.
- **Links between modules**: links to actors, malware, CVEs and articles in Malicious Packages, Sigma Rules and X Monitoring did nothing. They open the right page again.
- **Exposure Management**: a scanner result alone never confirms a vulnerability, old inventory never closes a finding, and paths in imported results no longer keep possible keys. Messages and code of SARIF results are not stored.
- **Exposure Management, breach reports**: the list of Have I Been Pwned stays available after a restart. The page tells apart what is not loaded, unavailable, old, or without a match, and **Load Breach Reports** asks the public sources on your click.
- **Case Manager**: evidence from Exposure Management is marked **Original deleted** when its profile or record is gone. Numbers of deleted records are never used again, so an old reference cannot open another record.
- **IOC Lookup History** is separate for each account of a browser, and no longer keeps the original Pulsedive answer.
- **Binary Lab**: on a Team Server only the person who started a job, or an administrator, can stop it.
- **OpenDir Hunt**: searches no longer visit the reported hosts, and the daily check of watched directories is removed. A direct check needs a confirmation. Requests use the checked address and stay in the directory. On a Team Server the page is for administrators, and each sees only their own hunts. Records are saved only if the provider allows it.
- **Infra Search, evidence instead of scores**: affiliation scores and confidence levels are gone, because nothing supported them. Each host now shows which searched values its record holds, who reported them and when. Older runs keep their scores with a warning.
- **Infra Search, hosts of the seed**: names and addresses from the seed lookup are no longer candidates. They have their own list.
- **Infra Search, observations**: favicon addresses, sizes and visual hashes were searched as favicon hashes, and parts of field names decided what a value was. Now field and format must both fit. Equal values keep all their sources and times.
- **Infra Search, shared services**: public DNS resolvers and other documented shared services are named. Catalog matches are "unverified leads" instead of threat attribution.
- **Infra Search, requests**: a run no longer asks GreyNoise about up to 50 candidates, and it uses the answers of the preview instead of asking again. The preview states the highest number of requests, and **Sources** shows what happened at each provider.
- **Infra Search, roles**: on a Team Server only administrators can change signature packs and the C2 Hunting Catalog, or open saved hunts and runs, because these have no owner yet. Searches of analysts are not saved there.
- **Infra Search, keys**: all engines use the saved key of the analyst. Keys of the server need the switch of the provider, now also GreyNoise with `MANTIS_GREYNOISE_SHARED_KEY`.
- **Infra Search, page**: a category saved in the C2 Hunting Catalog could run as HTML. All values are escaped, links are checked and addresses are defanged.
- **Infra Search, export**: JSON and CSV contain only candidates of the current filter whose sources all allow it, without original provider answers. CSV cells cannot start a formula.
- **Infra Search, errors and history**: no exception texts and no original provider answers in results, logs or saved runs.
- **Records that leave MANTIS**: Save Results, Copy JSON and details in cases on a Team Server now contain only sources whose license allows it. An administrator can open further sources with `MANTIS_EXPORT_TERMS_CONFIRMED`. This is separate from the permission for AI.
- **Article texts and AI**: Country & Industry Reports, Today's Intelligence and the AI chat no longer send texts of publishers or records of restricted sources. The AI gets titles, dates and extracted facts. `MANTIS_AI_ARTICLE_DOMAINS` allows the texts of single sites.
- **X Monitoring** loads no pictures from X by itself. A button loads the pictures of one post.
- **Error messages** of VirusTotal, Kaspersky TIP and ThreatFox no longer contain raw text of the failed request.
- **Saved keys**: the server refuses the invalid entry "input". `python auth_service.py --list-invalid-keys` finds old ones without showing their value.
- **AI requests**: answers of 20 more sources, among them VirusTotal, AlienVault OTX and abuse.ch, are no longer sent to the AI until an administrator confirms their terms in `MANTIS_AI_TERMS_CONFIRMED`. **MANTIS AI sees much less until you set this.** FOFA, ZoomEye, Kaspersky TIP and similar sources are never sent, also not inside mixed records.
- **Server keys on a Team Server**: VirusTotal, GitHub, Pulsedive, abuse.ch and MalShare keys of the server are now shared only with `MANTIS_VT_SHARED_KEY`, `MANTIS_GITHUB_SHARED_KEY`, `MANTIS_PULSEDIVE_SHARED_KEY`, `MANTIS_ABUSECH_SHARED_KEY` and `MANTIS_MALSHARE_SHARED_KEY`. **Team Servers that relied on these keys must set them.**
- **Team Server**: X Monitoring accounts, CTI categories and sources, shared exposure searches and forced feed updates need the administrator role. Analysts can browse and test only approved YARA sample folders.
- **IOC Search**: values typed into the search field were also saved as an API key named "input". This no longer happens.
- **AOF Intelligence and X Monitor results**: unsafe links are shown as text, and pictures from X are not loaded.
- **FOFA, ZoomEye, Netlas, LeakIX, Silent Push and Validin**: your own key now comes before the key of the server. **Team Servers that relied on their own keys must set `MANTIS_FOFA_SHARED_KEY`, `MANTIS_ZOOMEYE_SHARED_KEY`, `MANTIS_NETLAS_SHARED_KEY`, `MANTIS_LEAKIX_SHARED_KEY`, `MANTIS_SILENTPUSH_SHARED_KEY` or `MANTIS_VALIDIN_SHARED_KEY` to `true`.** Cached answers are separate for each key and analyst, and the results stay out of AI requests and Save Results.
- **LeakIX**: exposed secrets, file contents and file names are removed before results are saved or shown.
- **Validin**: names and addresses of domain owners are no longer kept.
- **AI requests**: if MANTIS cannot read the state of a page, it sends no page content.
- **Shodan**: your own key now comes before the key of the server. In Team Server mode the server key is shared only with `MANTIS_SHODAN_SHARED_KEY=true`. **Team Servers that relied on `SHODAN_API_KEY` must set it.** The rule covers IOC Search, Infrastructure Hunting with its scheduled hunts, and OpenDir Hunt. Cached answers are separate for each key and analyst.
- **AI requests**: private Triage analyses are left out. If MANTIS cannot remove restricted intelligence from a page, no page content is sent.
- **AlienVault OTX, Pulsedive and ThreatBook**: error messages no longer contain request addresses, API keys or raw provider text.
- **VirusTotal**: file names from VirusTotal could run script code in the results. They are now treated as text.
- **IOC Search**: API keys in the address of a failed provider request are removed from the error message.
- **Case Manager notes**: images from other websites are not loaded, neither in Markdown nor in Mermaid diagrams.
- **Shared indicators**: the value or type of an indicator that several cases use cannot be changed. One case can replace it with a corrected indicator.
- **Team Server Authentication, RBAC & Isolation**: Fixed authentication-disable bypass, `auth_change_password` `NameError`, monotonic same-second session revocation, admin RBAC on system-wide routes, per-user resource ownership isolation, and Hermes `/api/agent/` middleware authentication without bypassing user auth.
- **SSRF & DNS-Rebinding TOCTOU Protection**: Added pinned-IP outbound HTTP(S) transport (`_PinnedIPHTTPSAdapter` + `_safe_http_request` in `backend/ai_providers/adapters.py`, `_PinnedHTTPSHandler` + `_ValidatedRedirectHandler` in `backend/tool_installer.py`) preserving TLS SNI, certificate verification, and `Host` headers while blocking private/loopback/metadata targets and unsafe redirects for non-admin Team Server users and IDA downloads (preserving local Ollama/LM Studio for Workstation and admin users).
- **Credential Storage & Password Hygiene**: Stopped persisting plaintext administrator passwords in `.env`; upgraded Credential Stealer password storage to dedicated-key AES-256-GCM (`enc:v2:` via `MANTIS_CS_DATA_KEY` or `backend/data/credential_stealer.key`, independent of `MANTIS_SECRET_KEY`) with transparent `enc:v1:`/plaintext read compatibility and admin-only in-place migration (`POST /api/credential-stealer/credentials/migrate-encryption`). Masked plaintext credentials by default.
- **XSS, Sandboxing, Archive & CLI Hardening**: Escaped Malware DB rendering, enforced sandboxed CSP headers on served AI HTML reports, hardened `tool_installer.py` archive extraction against Zip Slip, set Mermaid `securityLevel: 'strict'` in Drawing Studios, and blocked unsafe Windows `.cmd`/`.bat` argv prompt injection in CLI AI providers.

### Fixed
- **Vulnerability Intel, CVE list**: the download of CVEProject works again. Its archive now holds a second archive, so MANTIS found no records. The lists show all published CVEs, not only those with exploit code. See [the guide](docs/features/vulnerability-intelligence.md) for the space it needs.
- **Provider logos**: every provider with a logo of its own shows it, and all pages use the same one. xAI showed the logo of X, and the logos of X, GitHub, Kaspersky and MISP were hard to see.
- **Python 3.10**: MANTIS starts again, and dates with unusual fractions of a second are read.
- **Installation on Windows** no longer needs the Microsoft C++ compiler.
- **Windows package**: Malware Similarity, Static Triage and the stealer parser check work in `MANTIS.exe`. Build an older package again.
- **Malware Analysis**: a finished analysis stayed on Running when many jobs were stored. Wide strings keep their first letter, and .NET files show their strings and native imports.
- **Malware Analysis, wording**: possible API use is no longer presented as confirmed behavior.
- **Visualization Tools**: a draft is still there after a refresh, linking a case causes no false conflict, and a studio closes when another person signs in. In Mindmap you can add the next topic while you still write the last one, Escape in Flow Chart drops the text, and Mermaid and Markdown Viewer refuse files without readable text.
- **Questions before an action, keyboard**: the focus moves into the dialog, stays there and returns. A question about deleting starts on Cancel. The windows of Sigma and YARA rules, vulnerabilities and feeds work the same way, and Tab passes the case picker.
- **SIGMA**: closing a rule with unsaved changes asks first.
- **Team Server, sign-in page**: it no longer appears when a provider or Telegram rejects a key. Your session goes on.
- **Today's Intelligence, AI brief and report**: a Telegram message without indicators no longer stops them.
- **Data Feeds**: four feeds could not be refreshed. **Data Updates**: a manual update no longer reports success for a vulnerability index that it did not update.
- **Knowledge Base**: without a connection the first search answers after seconds instead of 41, and missing catalogs appear as soon as the connection is back.
- **Case Manager, STIX export**: indicators that STIX cannot hold are named instead of left out.
- **Malware Similarity** works on a Team Server, the best evidence comes first, and the page goes to the result of your last choice.
- **Telegram, live feed**: MANTIS asks Telegram for new messages only while the feed is open.
- **Evidence Collection, Verify Integrity** names the missing and changed files.
- **Keyboard**: cards, lists, templates and map countries work with Tab, Enter and Space. More text has enough contrast.
- **Notifications** without a tone showed the word "notifications" in place of an icon.
- **Ransomware Intelligence**: a source without access no longer says "0 claims, stored in MANTIS".
- **Agentic AI, overloaded provider**: Hermes no longer sends the same evidence again and again. The run ends after seconds with a clear message.
- **Background Activity, progress**: the PoC index is no longer shown as ready while it still downloads, and a retry no longer starts a second update loop. CVEProject no longer waits forever if its release list or archive cannot be read. A retry starts without the old total, and unpacking no longer shows 99%.
- **Kaspersky TIP, Team Server**: the daily update of the actor list no longer uses the key of an analyst. It needs a key in `.env`. The storage note in API Keys also names the right mode.
- **Malware Analysis, attribution**: general words such as "global", file names and version numbers no longer count as evidence. Older reports keep their text and are marked as unverified.
- **Malware Analysis, steps**: AI steps and attribution are no longer shown as done if they never ran.
- **Malware Analysis, page**: a refresh no longer removes chosen files, changed options and the scroll position.
- **AI Workspace Exporter and IDA Database Enrichment**: host paths work. Enrichment no longer takes over a saved threat attribution setting.
- **Binary Reversing**: unsaved notes are kept when you open another function, and the question before deleting names all samples of the job.
- **CTI Articles, collection**: one unusual page no longer stops a whole feed. Pages in other encodings and compressed feeds are read, tables and loose text are kept, and menus are left out. A feed that gives only a teaser is completed from the public page. When a site refuses its pages, MANTIS stops after three requests and shows the summary from the feed.
- **CTI Articles, reader**: long articles are complete instead of ending after 20,000 characters, old articles have paragraphs, and Malware.news posts no longer show HTML code. A note says when only a summary is stored or a text may belong to another story.
- **CTI Articles, sources**: each status gives its reason. Restrictions by the publisher are separate from failures, a refused feed no longer shows a new collection date, and a feed without stored articles is not "Active". A collection no longer resets the feed address and category that you changed.
- **Vulnerability Intelligence, chart by year**: the lower part with the years was cut off. The panel now grows with the chart.
- **C2 & Tool Exposure, detail panel**: **Check providers** seemed to do nothing, because its progress and errors appeared behind the panel. It is now **Run Passive Check**, shows progress and results in the panel, names the reason of a failure, and is disabled with an explanation when no key is available. The copy button says what it copies, and History is complete right after a check.
- **MANTIS wordmark**: the sidebar, Home and sign-in use the original Michroma font again, now bundled, with a normal A in the same color as the other letters.
- **Country Threat Landscape, Threat Actors**: this source was always empty. It now shows actors that target a country and, separately, actors that are reported to come from it.
- **OpenDir Hunt**: a named threat actor now links to its Knowledge Base record.
- **CTI Articles**: deleting a source also removes the quotes that MANTIS took from its articles. With a retention limit, approved records can stay and are marked when the article is no longer stored.
- **Case and record search**: a click below an open result list could miss, for example on **New case**.
- **Vulnerability Intel**: approved intelligence from CTI Articles never appeared, and the error was hidden.
- **Infra Search**: registration notices of VirusTotal appeared as page titles, RIPEstat counted all prefixes of a network, and Etugen results were not visible.
- **Infra Search, Censys**: searches with field names of the old Censys search are no longer sent.
- **IOC Search**: a word search without a VirusTotal key failed with an error. A rejected API key and a refused plan are now told apart.
- **Sigma Rules, Discord Intelligence, Telegram bot messages**: an older answer could replace a newer one.
- **MANTIS AI**: Cancel in the note of a false positive still marked the evidence.
- **Binary Lab, several samples in one job**: reports, functions, logs, hashes and attribution now belong to the right sample, also after **Resume**. Finished samples are not analyzed again.
- **Binary Lab, attribution**: a report without a stated actor or confidence no longer shows "Attributed", "Moderate" or "High".
- **Binary Lab, jobs**: a new job is no longer shown as interrupted, and a job that you stop before it starts does not run.
- **Malware Repository**: two samples with the same name no longer replace each other in Binary Lab, and a file that an interrupted upload cut off is repaired by the next upload.
- **Upgrade of `infra_hunts.db` and `opendir_hunt.db`**: a backup counts only when it is undamaged and holds the present records. Otherwise MANTIS makes a new one, or changes nothing.
- **Infra Search, C2 catalog leads**: a JARM that the catalog lists for several families now names all of them. Edited and deleted queries count at once.
- **C2 & Tool Exposure**: hosts are marked as new only between two complete checks, saved error messages contain no key, only administrators see the edit buttons, and the page is cleared when another person signs in.
- **C2 Hunting Catalog**: the list of labels without a profile no longer runs sideways.
- **API key status on all pages**: IOC Search locked sources whose key is saved only in your account, although lookups use that key. The Sample Downloader and the downloads from MalShare and VirusTotal had the same fault. C2 & Tool Exposure, AI Binary Lab, Kaspersky, Leak-Lookup and X Monitoring now say when a key exists but this feature cannot use it. All pages also separate unreadable, refused, limited and unverified keys.
- **Provider keys on a Team Server**: keys in a shared browser were used for, and shown to, the next person who signed in. They now belong to one account and come back only for it. Keys without a known owner have to be entered again.
- **OpenDir Hunt, API keys**: New Hunt showed "No API key" for keys that the settings showed as configured. It now also uses the keys of this browser, like IOC Search, and separates a missing key from a missing organization ID, an unreadable key and a key that the provider refused.
- **OpenDir Hunt**: normal files such as `libgcrypt` or `powershell` no longer look suspicious. A listing that was cut no longer marks files as removed. Country and result limit are used.
- **CTI Articles**: CVE lookups found nothing. **Local YARA**: YARA searches did not ask it. **Netlas**: the AS number was missing.
- **Knowledge bases**: lookups downloaded up to 15 catalogs when none was stored. They now read local data only.
- **Local RSS**: a defanged domain could match its parent domain.
- **VirusTotal**: a domain lookup sent 11 extra requests. Each relation now loads on a click.
- **ScanMalware**: it was asked although it was not selected. It now runs only on a click.
- **Rate limits**: AlienVault OTX, ThreatFox, Malware.News and Kaspersky TIP pause after a rate limit instead of asking again.
- **Silent Push**: a lookup needs one request instead of three or five. Errors inside a successful answer were kept as results, and the risk score of domains was missing.
- **Validin**: a lookup needs two requests instead of seven or nine. Certificates, pages and source lists were listed as DNS records, first and last seen were missing, and every HTTP 403 was called a plan restriction. Saved keys of analysts now work for all Validin functions.
- **FOFA, ZoomEye, Netlas and LeakIX**: errors no longer look like missing records and are no longer kept. Netlas records were read at the wrong level, so many fields were empty.
- **GitHub Threat Intel Repos**: one missing or private repository made the whole search fail without a reason. The reason is now shown.
- **GitHub**: the same file is listed once, incomplete searches are no longer shown as no records, and file names and Git IDs no longer reach the AI as indicators.
- **Shodan**: errors were kept for up to 24 hours, so a lookup kept failing after the cause was gone. Errors are no longer kept, and now name the cause: key, plan, credits, rate limit, timeout or server.
- **Shodan**: **View History** and **Load More** did nothing. Domains such as `scanme.org` were refused. JA3S was shown as JARM.
- **Malware.News**: topics appeared once per post, unexpected answers looked like "no records", incomplete searches were kept for 30 minutes, and some exact matches in defanged text were dropped. Topics are no longer loaded while scrolling.
- **Malware Lab**: the AI Combined Report included Kaspersky Sandbox and Similarity results, and a command-line AI could read them in its working folder.
- **Kaspersky actor profiles**: a request with an empty token was answered with the last token used on the server.
- **Kaspersky TIP**: lookups stopped after 15 seconds although Kaspersky documents up to 60, and such requests still count. An unknown hash was shown as an error, and sources that the subscription does not cover looked empty. Nested WHOIS data and contacts are no longer raw JSON.
- **YARAify**: every file that YARAify knew was shown without data, because MANTIS expected a list and the API returns one object. Local YARA rules that name the hash are listed separately and are not counted as detections. A lookup needs one request.
- **Hybrid Analysis**: lookups always reported no records: the provider changed its search answer and MANTIS still read the old format. Hash and term searches read the current formats, and provider errors are no longer shown as missing records.
- **Triage**: lookups keep every match instead of only the first reports, a missing score is no longer shown as 0, and extracted credentials are left out. Triage and Hybrid Analysis share one searchable list with a details window.
- **MalShare**: lookups tell missing records, a rejected key, the rate limit and unexpected answers apart, and the API key can no longer appear in an error message.
- **AI assistant**: a sandbox verdict could be reported as a malware family.
- **MalwareBazaar**: an unknown hash was shown as a provider error. A lookup also sent up to about 20 extra requests for related samples; these are now started by the analyst.
- **GreyNoise**: addresses without a record were shown as results, and missing values as "No". Unsupported addresses no longer use the quota.
- **SANS ISC**: the number of distinct targets was described as attack packets, and packets, country and feed listings were dropped.
- **AbuseIPDB**: missing values were shown as zero, and the AI assistant did not receive the score. Report comments are no longer sent to the AI provider.
- **Destroylist**: a list without usable records was marked healthy with 0 records.
- **Data Feeds**: the filter buttons had lost their style.
- **Reputation Feeds**: address ranges in most lists never matched, hashes and URLs were not searched, and Destroylist was read as empty after its format changed. An empty download no longer replaces stored records, and record counts are corrected once.
- **Reputation Feeds, results**: no match is shown as "No records" instead of "Results available". Tor, VPN and similar lists are context, and copies of one list count as one original list.
- **ThreatBook Community**: judgments were never read because of a different spelling in the API. CDN, Gateway and similar labels are no longer treated as threat findings.
- **Pulsedive**: properties are no longer joined into one text. Associated threats and feeds no longer make shared infrastructure look malicious. A lookup needs two requests instead of four.
- **AlienVault OTX**: a failed section no longer looks like missing data, and pulses with the same title but different IDs stay separate.
- **ThreatFox**: refused queries are no longer shown as "no records", and text matches for other addresses are listed apart.
- **VirusTotal**: the detection ratio no longer counts engines that gave no verdict, and relationships and comments load further pages.
- **IOC Lookup History**: looking up an indicator again no longer replaces its earlier results. Opening saved results no longer contacts ScanMalware, VirusTotal or Malware.News by itself.
- **IOC Search, lookups**: a new search or Reset stops the running lookup, so late answers no longer change the new results. A lookup continues when you open another page and come back.
- **IOC Search, source states**: missing keys, rate limits, timeouts and errors are no longer shown as "no data", and one failed source no longer marks the whole saved lookup as failed.
- **IOC Search, sources**: the selection is saved and no longer reset when the indicator type changes. A search without a source is not sent.
- **IOC Search, providers**: the list no longer moves while sources answer, and the open provider is not switched. The Case Manager card appears during a live lookup again.
- **AI Binary Analysis Lab**: the parts of the page were placed side by side instead of below each other.
- **Case Manager on Team Server**: linked visualizations follow the case. All analysts can read them, and only the owner can change them. Drafts that are not linked stay private.
- **Ransomware Intelligence**: a claim that two sources report is counted once, and different spellings of a group are one group. Missing data is no longer shown as zero.
- **Ransom notes**: spaces and drawings in a note are kept as published.
- **Offensive AI Intelligence**: a synchronization without changes no longer stores another snapshot.
- **Vulnerability Intel**: CVSS scores in the current PoCIndex format are read again. Before, about 94% of CVEs showed no severity. EPSS and exploit-code counts now cover only the CVEs in the dataset.
- **CTI Articles**: corrected publishers, impossible publication dates and descriptions. Links that an article only cites are no longer listed as indicators. Repeated stories are linked, duplicate feeds are not polled, and a feed whose site refuses article pages shows "Articles refused".
- **Country & Industry Reports**: country reports no longer carry the label "Industry Report", and general news and repeated articles are not counted.
- **X Monitoring**: file names, version numbers and partial IP addresses are no longer stored as domains. A saved API key is shown separately from the health of the provider.
- **Knowledge Base**: Kaspersky TIP profiles show formatted text and country names. Related records open by name.
- **Breach Monitoring**: reports without a link are no longer merged with each other.
- **Malware Repository**: uploading a known sample again no longer overwrites its details.
- **Case Manager, data integrity**: the number and history of a deleted case are never passed to a new case. Text and lists over the limit are refused instead of cut. Adding an indicator again keeps the existing case note, enrichment keeps all analyst tags, and references that contain commas stay whole.
- **Case Manager, team use**: when two analysts edit the same field, the second save is refused with a message instead of overwriting the first. The history names indicators, changed fields, changes to shared indicators and deleted evidence.
- **Case Manager, imports and samples**: 5,000 indicators import in under a second in one step, without stopping MANTIS for other users. MWDB samples are now delivered as password-protected ZIP archives (password `infected`), and samples with non-Latin file names can be downloaded.
- **Stealer Intelligence**: evidence import reports its real progress, also inside one large file, and can be cancelled.
- **Settings UI Fixes**: Fixed duplicate native `<select>` dropdown arrows in MANTIS AI Settings, separated NetAPI's eye toggle from its `Test` button to eliminate overlap, fixed active API key cards vanishing mid-edit under `Configured`/`Not Configured` filters (status filters now use saved state), replaced the non-functional `Configure MWDB` button (whose dialog rendered inside hidden `#ti-cases-pane`) with an inline form, and made all API key visibility toggles keyboard-accessible (`aria-label`, `aria-pressed`, `autocomplete="new-password"`).
- **Detection & Intelligence Accuracy**: Corrected Sigma fail-closed evaluation and unified converter target aliases (`normalize_sigma_target`); fixed C2 fingerprint/JARM/SilentPush URL handling, C2Intel CSV & CINS feed parsing, Binary Lab job pagination, Today's Intelligence `48h`/`30d` date ranges, structured provenance-aware AI correlation, and capped excessive LLM calls in Threat Assessment.
- **Data Integrity & UI Fixes**: Removed fabricated ransom-note seeding and excluded legacy sample-seeded records from matching/statistics without deleting genuine evidence; fixed `sample_similarity` tempdir leak, `top-nav.js` outside-click close, non-Chromium download fallback in `samples-downloader.js`, and Windows AI provider test-harness compatibility.

### Performance
- **Infra Search**: a lookup of an address sends two requests less, and of a domain one.
- **Binary Lab**: two jobs run at a time (`MANTIS_BINARY_LAB_MAX_JOBS`), finished output is not searched at every refresh, and large ZIP downloads no longer fill the memory.
- **Shodan**: an IP lookup sends one request instead of three, a domain search two instead of four.
- Matching a case with 3,000 indicators against AOF Intelligence or NetAPI took over 30 seconds and now uses the database index.
- The NetAPI honeypot import no longer reads a whole table for every address. It blocked other pages that use the feed database for minutes.
- Lazy-loaded the 1.19 MB `world-map-data.js` asset on demand instead of at initial page load.
- Moved blocking Telegram MTProto SQLite and archive operations off the async event loop (`asyncio.to_thread`).
- Optimized X Monitor search with FTS5 and batch entity queries, eliminated repeated DB initialization in X Monitor and Sample Similarity, and added thread-safe bounded TTL caches across `intel_query.py`.

### Changed
- **One version number**: the API, the MCP server and the Windows package now take it from the file `VERSION`. Before, the API said 0.1.1 and `VERSION` 0.1.0.
- **IOC Search**: a source that answered only in part is now marked **Partial results**, and the result says which part failed.
- **C2 & Tool Exposure and the Kaspersky pages** also use the keys saved in your account, not only those in the browser.
- **ThreatBook CyberStrikeAI feed**: unavailable, because the publisher documents no HTTPS address.
- **GitHub Intel Sources**: new name of the GitHub repositories in Settings and of the source in IOC Search. Your saved list and its behavior stay the same.
- **One page layout**: header, side margins and spacing start at the same place on every page, also in Settings, Discord Intelligence and Telegram Auth Settings, in both modes. The content no longer moves sideways when a page gets a scrollbar.
- **Team Server**: new sign-in page, Users & Team, and Deployment & Storage. Paths of analysis engines are now only in Settings, Analysis Tools.
- **Console and server log**: the console shows the mode, the address, warnings and errors. Startup timings and background messages go to `backend/data/logs/mantis.log`, with rotation and without secrets. Requests are no longer logged, unless you set `MANTIS_ACCESS_LOG=1`.
- **Consistent page layout**: tabs, filter rows, tables and forms have the same position, height and spacing on every page. Tabs work with the arrow keys, wide tables keep their row actions in view, the source filter of IOC Search has a normal height, and CTI articles without a picture start with their text.
- **Home**: replaces the splash screen with a search that starts an IOC lookup, shortcuts to Infra Search, Case Manager, Malware Analysis and Today's Intelligence, and your five most recent investigations. Reopening one sends no provider request. The **Data ready** indicator in the header now stays visible.
- **Reverse Engineering Utilities**: redesigned with the same form as Malware Analysis. Binary Reversing starts with a table of all samples, code has more room, and exports and enriched databases are listed with their files.
- **Malware Analysis**: redesigned New Analysis, Jobs and Engine Settings. A summary shows what will run and what leaves the computer, reports have an outline and links to functions, strings and imports have their own lists, and jobs opened from a case lead back to it.
- **Tabs**: all pages, drawers and dialogs use the same rounded tabs with a light yellow mark for the active one. In narrow windows they wrap instead of scrolling out of view.
- **Country flags**: every page shows the flag and the name of a country with the same bundled pictures, also on Windows, where emoji flags are missing. MANTIS no longer loads flags from flagcdn.com. A code such as NL is shown as Netherlands, and an unknown country gets a neutral symbol.
- **Country Threat Landscape, Intelligence Coverage**: one closed line with available sources, records and last sync. A table of the sources and their explanations open on request.
- **Background activity**: the panel for data preparation at the start is replaced by a small indicator next to Quick Lookup. It shows how many datasets are ready and how many downloads failed. A click opens the details with progress and Retry. It closes by itself when everything is ready.
- **Fewer clicks**: VirusTotal relations, Pulsedive history, AbuseIPDB periods, OTX pulses, local YARA rules, Today's Intelligence, Discord and Telegram filters, and OpenDir comparisons react to the selection. Buttons that spend quota stay.
- **Messages**: Sigma Rules, user accounts, Mind Map and Map Chart use short notifications and forms instead of blocking message boxes. A new password is no longer typed in plain text.
- **C2 & Tool Exposure**: one Shodan page for each query by default, a question before more, at most 100 requests for a check (`MANTIS_EXPOSURE_MAX_REQUESTS`), and one check for each tool at a time.
- **IOC Search**: the refinement of all sources is completed. Checks with real accounts are outstanding, see [IOC Search closure](docs/ioc-search-closure.md).
- **MISP results**: the tables of events and attributes have five columns and fit the page. All details remain.
- **IOC Search**: neutral colors, JetBrains Mono for technical values, and VirusTotal opens with the detections. The source is now called AOF Intelligence.
- Scrollbars are neutral instead of yellow in all modules, and the selected sidebar module has a neutral background.
- **AI Binary Analysis Lab**: Create Case is now called Start AI Session, because it opens a MANTIS AI session and not a case.
- **Today's Intelligence**: a dashboard with the tabs Overview, Threat Activity, Research and Sources. Every priority lists its evidence, and every AI statement links to a source.
- **Today's Intelligence, daily collection**: the page is collected once a day in the background and stored, so it opens at once after a reload or a restart. Periods and filters no longer contact the sources. The page shows the date, time and exact period of the briefing. A failed refresh keeps the earlier briefing.
- **Today's Intelligence, vulnerabilities**: severity and text filters now cover every CVE that NVD published in the period, not only the newest 200.
- **Ransomware Intelligence**: all seven pages are redesigned with comparison periods, coverage figures, sorting and page sizes. "Crypto Addresses" is now "Crypto Wallets". Records that you added stay as they are.
- **Shared design**: YARA, Threat Hunting Library, Stealer Intelligence, Telegram, X Monitoring, Breach Monitoring, Malware Repository, Sample Downloader, Knowledge Base, CTI Articles, Country & Industry Reports, Vulnerability Intel and Malicious Packages now follow the SIGMA layout. They share page headers, tabs, tables, charts, paging and action menus, and each page has one scrollbar.
- **Icons**: the interface uses the bundled Material Symbols Outlined font instead of text symbols and emoji.
- **Navigation**: modules with their own tabs are single sidebar entries. "X" is now "X Monitoring" and "Breach" is "Breach Monitoring".
- **AI availability**: AI controls are disabled when no provider is available and explain why when you click them. Other functions keep working.
- **CTI Articles**: cover images or publisher logos, a searchable publisher filter, and Overview, Indicators and AI Summary tabs. Other topics and repeated stories are hidden by default.
- **Country & Industry Reports**: targeted countries, actor origins and mentions are separate, and every statement in an AI brief links to its source articles.
- **Vulnerability Intel**: "Actively Exploited" is now "Known Exploited", because it shows membership of the CISA KEV catalog.
- **Malicious Packages**: a local index of OSV advisories shows the finding and who reported it, with separate published and modified dates.
- **Sample Downloader** (formerly VirusTotal Sample Downloader): MalwareBazaar is available next to VirusTotal and needs only a free abuse.ch Auth-Key. You can check availability and metadata before a download, and compare both repositories. Password-protected ZIP archives are the default, and a download now needs your confirmation of safe handling. The earlier `/api/vt/download` routes still work.
- **YARA**: rule names are shown with spaces instead of underscores. Rule identifiers, search and exports are unchanged.
- **Repository selection**: SIGMA, YARA and Threat Hunting Library share one Select All / Clear All button with a count.
- **Article retention**: MANTIS keeps all collected articles. Set `MANTIS_RETENTION_DAYS` to delete older ones.
- **MANTIS AI Settings UI/UX Redesign** (`frontend/ai.js`, `frontend/ai-provider-ui.js`, `frontend/styles.css`, `backend/test_ai_provider_ui_playwright.py`): consolidated into a single header and 4-column AI Engine overview strip; reorganized into logical Provider → Connection → Model → collapsible Advanced Parameters sections; added 4-way segmented category tabs with icons, connection-gated `Discover Models` with searchable model filter, explicit unsaved-changes indicator + `Discard Changes`, async loading spinners, two-step `Clear Key` confirmation, Font Awesome eye/eye-slash toggle, collapsible OAuth help disclosure, targeted focus-preserving DOM updates, and consolidated workbench CSS.
- **Settings → API Keys UI/UX Redesign & Component Consolidation** (`frontend/api-keys-ui.js`, `frontend/index.html`, `frontend/app.js`, `frontend/styles.css`): replaced 810+ lines of static provider HTML with a centralized metadata-driven component matching MANTIS AI Settings; added a 4-column Integration Overview bar, collapsible Built-in Threat Sources disclosure, unified search/status/capability toolbar (including `Email` and `X Monitor`) with empty state, viewport-pinned sticky Save/Discard bar with deployment-aware storage notice, segmented **X / Twitter** authentication control preserving credentials across switches, left-aligned **MISP** TLS/SSL verification toggle with security warning when disabled, and an inline **MWDB** configuration form (`GET`/`PUT /api/ti/mwdb/config`).
- **Engine Consolidation & Architecture**: Extracted `backend/ioc_utils.py`, `backend/routers/malware_db_routes.py`, `backend/routers/credential_stealer_routes.py`, and `frontend/app-utils.js`; migrated FastAPI `@app.on_event` hooks to `@asynccontextmanager` `lifespan`; unified C2/Infra URL loaders, Sigma converter registries, and deduplicated RSS/Breach Watcher/OpenPhish feeds; bundled verified offline `mermaid@10.9.1` and `marked@12.0.2` under `frontend/vendor/` with license attribution (`THIRD_PARTY_LICENSES.md`).

### Removed
- **IOC Search**: the panels with raw provider data. Useful values are part of the result.
- **OpenDir Hunt**: the interest score with `/api/opendir/settings/scoring` and `/api/opendir/score-histogram`, and the setting `MANTIS_OPENDIR_WATCH`. Old values stay in the database.
- **Scheduled infrastructure hunts**: the timer is gone and `run-due` answers with HTTP 409 until a review. Saved hunts are kept and can be run by hand. `MANTIS_INFRA_MONITOR_ENABLED` has no effect.
- **Twitter/X in IOC Search**: TwitterAPI.io states that its service ended on December 19, 2026. Saved lookups stay readable, and X Monitoring keeps the Official X API.
- **ScanMalware**: it was never a registered source. Saved keys stay.
- **Infra Pivot**: the page, its background investigations and exports, and all `/api/infra-pivoting` endpoints. Anyone who could reach these endpoints could read investigations and original provider answers of other analysts. Saved investigations stay in `backend/data/infra_pivoting.db`, which MANTIS no longer opens. `python backend/data_safety.py archive-retired` makes a protected copy. Infra Search, Infra History and OpenDir Hunt are unchanged.
- **Threat Assessment & Triage**: the assessment in IOC Search, and the summary cards, role labels and "Attribution & Playbook" tab in Infra Pivot that used the same engine, with their API endpoints. The classifications were not reliable. Provider results, manual pivots and MANTIS AI are unchanged, and saved lookups stay readable.
- **CyberBriefing**: its website is unavailable. The source, its API key setting and `/api/cb-more` are gone. Saved lookups and case evidence stay readable, and stored keys are not deleted.
- **ThreatMiner**: its API has been unreachable for at least eight weeks. Saved results and case evidence stay readable.
- The Exposures tab in Telegram. Stealer Intelligence covers leaked credentials, and the stored records are kept. The Live Feed has a new "Target matches only" filter.
- Retired deprecated AI AEAD execution code (`run_case_aead`) while preserving historical reports and API compatibility.
- Telegram Toolkit no longer deletes the webhook of a bot. Mode A sends `/start` to the bot with your own Telegram session, after you confirm.
- Disabled brittle external file-host scrapers in Credential Stealer; retained authorized local/staged evidence analysis.
- Removed confirmed dead files (`backend/tg_auth.py`, `backend/similarity_service.py`, `backend/similarity_ida_extract.py`, `backend/similarity_headless_ida_runner.py`, `frontend/vt-monitoring.js`, `frontend/vt-monitoring.css`, `frontend/misp_cb_renderers.js`, `docs/infra_hunting.md`), unused `intel_query.py` helpers, and orphaned `acquire_*.json` generation.

### Migration & Release Checks
- **Automatic backups** (`backend/data_safety.py`): before an update changes a database, MANTIS copies it once to `backend/data/backups/`. It stops without changing that database if the copy fails or disk space is too low.
- State files that MANTIS writes are now in `backend/data/state/`, so they no longer block `git pull`.
- Added `UPGRADE.md` with the steps to update and to restore a backup.
- Articles classified before this version have no country role until you choose "Add country roles", which sends them to your AI provider again.
- **Operator Migration**: Remove any legacy plaintext `MANTIS_ADMIN_PASSWORD` from `.env` once bootstrapped; back up `backend/data/credential_stealer.key` (or set `MANTIS_CS_DATA_KEY`) alongside `credential_stealer.db`; optionally run `POST /api/credential-stealer/credentials/migrate-encryption` as admin to upgrade legacy plaintext/`enc:v1:` rows to `enc:v2:`.
- **Pre-Release Checks**: Run automated dependency advisory scanning (`pip-audit` / `urllib3>=2.2.2` upgrade check) prior to tagging a public release. See `docs/security-debt.md` for tracked residual debt.

### Tests (Phases 2–7)
- Added `backend/test_phase2_security.py`, `backend/test_phase3_functional.py`, `backend/test_phase4_cleanup.py`, `backend/test_phase5_consolidation.py`, `backend/test_phase6_architecture.py`, and `backend/test_phase7_integration.py` (152 / 152 passing across all 16 suites).

### Added
- **API Endpoints Directory Page** (`backend/routers/api_catalog_routes.py`, `frontend/api-endpoints.js`, `frontend/api-endpoints.css`): added an **Integrations → API Endpoints** page in the sidebar and top navigation backed by `GET /api/catalog/endpoints`, dynamically cataloging all 534 live `/api/*` endpoints across 16 categories with search, category/auth/HTTP-method filters, parameter and JSON payload previews, one-click Copy Path / Copy cURL, Swagger UI / OpenAPI links, and JSON catalog export.
- **Native Offensive AI Intelligence integration**: keyless daily structured and curated feed ingestion with full metadata, source resolution, atomic last-known-good caching, snapshots and deltas, statistics, CSV/JSON export, complete IOC Search records and pivots, Infra Search/Pivot correlation and filters, AI Red Team exposure summaries, targeted MANTIS AI retrieval with citations, and versioned TI case evidence.
- **Comprehensive NetAPI Integration** (`backend/netapi_service.py`, CC BY 4.0):
  - Centralized NetAPI provider supporting all free keyless endpoints (`ip`, `ip-all`, `url`, `url-all`, `compromised-check`, `search-new`, `compromised-zone`, `netapi_top1mln.csv`) and optional Bearer-authenticated endpoints (`lookup-domain`, `lookup-ip`, `me`) with shared rate limiting, `Retry-After` handling, bounded streaming, single-flight caching, and atomic SQLite synchronization inside `reputation_feeds.db`.
  - Registered 5 logical Data Feeds (`netapi_ip_active`, `netapi_ip_historical`, `netapi_domains_active`, `netapi_domains_historical`, and optional contextual `netapi_top1m`) with deduplicated active/historical IP storage and last-known-good protection.
  - Today's Intelligence: dedicated **NetAPI — Honeypot Attack Activity** panel (unique attacking IPs, newly observed vs returning active, attack classifications, malware families, CVEs, MITRE ATT&CK links, sensors, top countries/ASNs, `24h`/`48h`/`7d`/`30d` time ranges, freshness, coverage disclosure, and CC BY 4.0 attribution); removed NetAPI duplication from Advisory & News Watch.
  - IOC Search: native NetAPI provider for IPv4, Domain (preserving `cert-polska`, `sinkhole-ns`, `related-phishing` classifications and exact vs parent-domain matches), URL (host-reputation-only disclaimer), and Keyword (`search-new` newly registered domain leads).
  - Vulnerability Intelligence (PoC Index): exact CVE honeypot exploitation activity correlation from nested `threats[].cve` records (independent contextual signal, never overriding CVSS/EPSS/KEV).
  - Malware & Tools: compact **Recent Honeypot Activity (NetAPI)** section in malware detail modals matched by name and aliases.
  - Infra Pivot & Infra Search: passive NetAPI domain/IP enrichment, ASN, nameservers, registrar, and co-hosted domain pivots with shared-infrastructure suppression.
  - MANTIS AI & TI Case Manager: wired NetAPI into `ai_source_router`, `ai_pivot_registry`, `ai_provider_normalizers`, `agent_tools`, `ai_case_service`, `threat_assessment`, and bulk local feed matching (`POST /api/netapi/bulk-match`).
  - Settings → API Keys: added NetAPI optional token configuration, Team Server per-user vault support, and live account tier/limits test (`POST /api/netapi/status`).
- CLI Tools tab also lists ChatGPT / Codex (Sign-in) (desktop app). It stays in Account / OAuth too.
- Account / OAuth tab: ChatGPT / Codex is the only direct sign-in provider. MiniMax, xAI Grok, Qwen and Anthropic are listed as not available as direct sign-in, with the reason and an API-key alternative. Anthropic prohibits third-party Claude.ai login; Qwen's OAuth free tier was discontinued on 2026-04-15; MiniMax and xAI OAuth are only available inside partner agents.

### Fixed
- Settings → MANTIS AI: switching provider category no longer clears the saved model or executable path; the saved provider stays selected when it belongs to the tab.
- Settings → MANTIS AI: "Clear Stored Key" is hidden for CLI Tools and Account / OAuth providers, which store no key.

### Changed
- AI settings: API Endpoint URL and API Key are blank by default. The endpoint is no longer pre-filled from a provider preset; enter it and save. A saved endpoint and key are kept as before.
- Unconfigured AI settings now default to OpenAI (API Key Based tab, with a models-list link) instead of Custom OpenAI-compatible, which has no models page. Saved settings are not changed.
- AI provider categories are now four: API Key Based, Local-Hosted LLM, CLI Tools and Account / OAuth (was "CLI / Desktop App SSO"). ChatGPT account sign-in moved to Account / OAuth. Single source of truth: `ai_service.AI_PROVIDER_CATEGORIES`, sent to the frontend as `providers[].category`. Binary Lab uses the same four categories; its Custom OpenAI-compatible entry is now API Key Based, as in MANTIS AI.
- No provider settings are migrated: provider ids are unchanged, so saved settings keep working.
- Not added as account-OAuth providers (no officially permitted direct integration): Anthropic consumer plans (Anthropic prohibits third-party use of Claude.ai OAuth tokens), Qwen (the Qwen OAuth free tier was discontinued 2026-04-15), MiniMax and xAI (no third-party OAuth documented). Use their API keys instead.

### Tests
- `backend/test_offensive_ai_intel.py`: merge fidelity, JSON-safe YAML dates, exact/ASN/CIDR/campaign/bulk lookup, snapshots and removals, full export, last-known-good failure behavior, AI relationships, and versioned TI case evidence.
- `backend/test_ai_provider_categories.py`: category assignment, payload shape, frontend/backend category parity.

### Changed
- Settings → MANTIS AI: removed the hardcoded Model Identifier suggestions (datalist and quick-pick pills). Each provider now links to its own models list instead (OpenAI, Gemini, Anthropic, DeepSeek, OpenRouter, Groq, Together, Mistral, xAI, Ollama, LM Studio, LiteLLM, Azure OpenAI).
- Switching provider no longer pre-fills a default model ID; the user enters it.
- The models-list link falls back to the bundled provider table so it appears even before the backend is restarted.
- Provider ordering: OpenAI is now first in the API Key Based group and Custom OpenAI-compatible last, so switching to the API Key Based tab selects a provider that has a models-list link.
- CLI / Desktop App SSO providers now link to their model lists too (Antigravity, ChatGPT, Claude Code, Copilot CLI, OpenCode).

## [0.1.0]

First versioned release. Earlier commits are not version-tagged.

### Added
- `VERSION` file at the repository root as the single source of the release version, read by `backend/version.py`.

### Fixed
- Today's Intelligence: URLhaus lane uses the abuse.ch Auth-Key export (the legacy CSV endpoint returns HTTP 410). Requires an abuse.ch key.
- Today's Intelligence: Feodo Tracker reads the `first_seen_utc` column.
- Today's Intelligence: SSLBL lane explains an empty range using the feed's own last-updated date.
- Today's Intelligence: new NetAPI honeypot lane (attack names and counts only).
- AI: Gemini requests always use the configured model identifier, even when the saved endpoint has a model in its path.
